using Moq;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using SignaCore.Domain.Services;
using SignaCore.Tests.Host.HealthChecks;
using Xunit;

namespace SignaCore.Tests.Domain.Services;

public class GatewayValidationServiceTests
{
    private static Mock<IAppRegistrationRepository> CreateAppRegRepoMock(AppRegistrationEntity? app = null)
    {
        var mock = new Mock<IAppRegistrationRepository>();
        mock.Setup(r => r.GetByAppIdAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(app);
        return mock;
    }

    private static AppRegistrationEntity CreateActiveApp(string appId = "testapp", string appSecret = "testsecret")
    {
        return new AppRegistrationEntity
        {
            Id = Guid.NewGuid(),
            AppId = appId,
            AppSecretHash = BCrypt.Net.BCrypt.HashPassword(appSecret),
            AppName = "Test App",
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            CallbackExpiresAt = DateTimeOffset.UtcNow.AddDays(1)
        };
    }

    /// <summary>Occupies the only BCrypt permit until the returned action is invoked.</summary>
    private static async Task<Action> HoldTheOnlyPermitAsync(BcryptWorkGate gate, CancellationToken cancellationToken)
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var holder = Task.Run(async () => await gate.RunAsync(() =>
        {
            entered.SetResult();
            release.Task.GetAwaiter().GetResult();
            return true;
        }), cancellationToken);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
        return () =>
        {
            release.SetResult();
            holder.GetAwaiter().GetResult();
        };
    }

    [Fact]
    public async Task ValidateAsync_WithValidCredentials_ReturnsSuccess()
    {
        var app = CreateActiveApp();
        var repoMock = CreateAppRegRepoMock(app);
        var service = new GatewayValidationService(repoMock.Object);

        var result = await service.ValidateAsync("testapp", "testsecret");

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.App);
        Assert.Equal("testapp", result.App.AppId);
    }

    [Fact]
    public async Task ValidateAsync_PassesCancellationTokenToRepository()
    {
        var app = CreateActiveApp();
        var repoMock = CreateAppRegRepoMock(app);
        var service = new GatewayValidationService(repoMock.Object);
        using var cancellation = new CancellationTokenSource();

        await service.ValidateAsync("testapp", "testsecret", cancellation.Token);

        repoMock.Verify(
            repository => repository.GetByAppIdAsync("testapp", cancellation.Token),
            Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WithEmptyAppSecret_ReturnsFailure()
    {
        var repoMock = CreateAppRegRepoMock();
        var service = new GatewayValidationService(repoMock.Object);

        var result = await service.ValidateAsync("testapp", "");

        Assert.False(result.IsSuccess);
        Assert.Equal("AppSecret is required", result.ErrorMessage);
    }

    [Fact]
    public async Task ValidateAsync_WithNullAppSecret_ReturnsFailure()
    {
        var repoMock = CreateAppRegRepoMock();
        var service = new GatewayValidationService(repoMock.Object);

        var result = await service.ValidateAsync("testapp", null);

        Assert.False(result.IsSuccess);
        Assert.Equal("AppSecret is required", result.ErrorMessage);
    }

    [Fact]
    public async Task ValidateAsync_WithNonExistentAppId_ReturnsFailure()
    {
        var repoMock = CreateAppRegRepoMock(null);
        var service = new GatewayValidationService(repoMock.Object);

        var result = await service.ValidateAsync("nonexistent", "secret");

        Assert.False(result.IsSuccess);
        Assert.Equal("AppId not registered", result.ErrorMessage);
    }

    [Fact]
    public async Task ValidateAsync_WithDisabledApp_ReturnsFailure()
    {
        var app = CreateActiveApp();
        app.IsActive = false;
        var repoMock = CreateAppRegRepoMock(app);
        var service = new GatewayValidationService(repoMock.Object);

        var result = await service.ValidateAsync("testapp", "testsecret");

        Assert.False(result.IsSuccess);
        Assert.Equal("App is disabled", result.ErrorMessage);
    }

    [Fact]
    public async Task ValidateAsync_WithExpiredCallback_ReturnsFailure()
    {
        var app = CreateActiveApp();
        app.CallbackExpiresAt = DateTimeOffset.UtcNow.AddHours(-1);
        var repoMock = CreateAppRegRepoMock(app);
        var service = new GatewayValidationService(repoMock.Object);

        var result = await service.ValidateAsync("testapp", "testsecret");

        Assert.False(result.IsSuccess);
        Assert.Equal("App registration has expired", result.ErrorMessage);
    }

    [Fact]
    public async Task ValidateAsync_WithNeverExpireCallback_ReturnsSuccess()
    {
        var app = CreateActiveApp();
        app.CallbackExpiresAt = null;
        app.CallbackUrl = "http://example.com/callback";
        var repoMock = CreateAppRegRepoMock(app);
        var service = new GatewayValidationService(repoMock.Object);

        var result = await service.ValidateAsync("testapp", "testsecret");

        Assert.True(result.IsSuccess);
    }

    [Fact]
    public async Task ValidateAsync_WithWrongAppSecret_ReturnsFailure()
    {
        var app = CreateActiveApp();
        var repoMock = CreateAppRegRepoMock(app);
        var service = new GatewayValidationService(repoMock.Object);

        var result = await service.ValidateAsync("testapp", "wrongsecret");

        Assert.False(result.IsSuccess);
        Assert.Equal("AppSecret mismatch", result.ErrorMessage);
    }

    /// <summary>
    /// A Public client holds an empty hash. Without the guard, <c>BCrypt.Verify</c> throws on the
    /// empty salt (a 500), so the guard must fail closed with the same shape as a wrong secret.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithAPublicClient_FailsClosedWithoutThrowing()
    {
        var app = CreateActiveApp();
        app.ClientType = OidcClientType.Public;
        app.AppSecretHash = string.Empty;
        var repoMock = CreateAppRegRepoMock(app);
        var service = new GatewayValidationService(repoMock.Object);

        var result = await service.ValidateAsync("testapp", "any-presented-secret");

        Assert.False(result.IsSuccess);
        Assert.Equal("AppSecret mismatch", result.ErrorMessage);
    }

    /// <summary>
    /// An anomalous Confidential row with an empty hash also fails closed rather than throwing.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_WithAnEmptyHash_FailsClosedWithoutThrowing()
    {
        var app = CreateActiveApp();
        app.AppSecretHash = string.Empty;
        var repoMock = CreateAppRegRepoMock(app);
        var service = new GatewayValidationService(repoMock.Object);

        var result = await service.ValidateAsync("testapp", "any-presented-secret");

        Assert.False(result.IsSuccess);
        Assert.Equal("AppSecret mismatch", result.ErrorMessage);
    }

    [Fact]
    public async Task ValidateAsync_RepeatedValidCredentials_SkipsBcryptAndStillReadsTheLiveRegistration()
    {
        var app = CreateActiveApp();
        var repoMock = CreateAppRegRepoMock(app);
        var cache = new AppSecretVerificationCache(
            new ManualTimeProvider(), TimeSpan.FromSeconds(30), 16);
        using var gate = new BcryptWorkGate(1);
        var service = new GatewayValidationService(repoMock.Object, cache, gate);
        var cancellationToken = TestContext.Current.CancellationToken;

        var first = await service.ValidateAsync("testapp", "testsecret", cancellationToken);
        Assert.True(first.IsSuccess);

        // The only BCrypt permit is held: a cached verification must not wait for it.
        var release = await HoldTheOnlyPermitAsync(gate, cancellationToken);
        var second = await service.ValidateAsync("testapp", "testsecret", cancellationToken)
            .WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
        release();

        Assert.True(second.IsSuccess);
        Assert.Same(app, second.App);
        repoMock.Verify(
            repository => repository.GetByAppIdAsync("testapp", It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task ValidateAsync_WrongSecretIsNotCached()
    {
        var app = CreateActiveApp();
        var repoMock = CreateAppRegRepoMock(app);
        var cache = new AppSecretVerificationCache(
            new ManualTimeProvider(), TimeSpan.FromSeconds(30), 16);
        using var gate = new BcryptWorkGate(2);
        var service = new GatewayValidationService(repoMock.Object, cache, gate);

        var wrongFirst = await service.ValidateAsync(
            "testapp", "wrongsecret", TestContext.Current.CancellationToken);
        var wrongSecond = await service.ValidateAsync(
            "testapp", "wrongsecret", TestContext.Current.CancellationToken);
        var correct = await service.ValidateAsync(
            "testapp", "testsecret", TestContext.Current.CancellationToken);

        Assert.False(wrongFirst.IsSuccess);
        Assert.False(wrongSecond.IsSuccess);
        Assert.True(correct.IsSuccess);
        repoMock.Verify(
            repository => repository.GetByAppIdAsync("testapp", It.IsAny<CancellationToken>()),
            Times.Exactly(3));
    }

    [Fact]
    public async Task ValidateAsync_AfterCacheTtlElapsed_VerifiesAgain()
    {
        var app = CreateActiveApp();
        var repoMock = CreateAppRegRepoMock(app);
        var time = new ManualTimeProvider();
        var cache = new AppSecretVerificationCache(time, TimeSpan.FromSeconds(30), 16);
        using var gate = new BcryptWorkGate(1);
        var service = new GatewayValidationService(repoMock.Object, cache, gate);
        var cancellationToken = TestContext.Current.CancellationToken;

        Assert.True((await service.ValidateAsync("testapp", "testsecret", cancellationToken)).IsSuccess);
        time.Advance(TimeSpan.FromSeconds(31));

        // The only permit is held: an expired entry must verify again and wait for it.
        var release = await HoldTheOnlyPermitAsync(gate, cancellationToken);
        var pending = service.ValidateAsync("testapp", "testsecret", cancellationToken);
        await Assert.ThrowsAsync<TimeoutException>(
            () => pending.WaitAsync(TimeSpan.FromMilliseconds(500), cancellationToken));
        release();

        Assert.True((await pending).IsSuccess);
        repoMock.Verify(
            repository => repository.GetByAppIdAsync("testapp", It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task ValidateAsync_AfterInvalidate_VerifiesAgain()
    {
        var app = CreateActiveApp();
        var repoMock = CreateAppRegRepoMock(app);
        var cache = new AppSecretVerificationCache(
            new ManualTimeProvider(), TimeSpan.FromSeconds(30), 16);
        using var gate = new BcryptWorkGate(1);
        var service = new GatewayValidationService(repoMock.Object, cache, gate);
        var cancellationToken = TestContext.Current.CancellationToken;

        Assert.True((await service.ValidateAsync("testapp", "testsecret", cancellationToken)).IsSuccess);
        cache.Invalidate("testapp");

        var release = await HoldTheOnlyPermitAsync(gate, cancellationToken);
        var pending = service.ValidateAsync("testapp", "testsecret", cancellationToken);
        await Assert.ThrowsAsync<TimeoutException>(
            () => pending.WaitAsync(TimeSpan.FromMilliseconds(500), cancellationToken));
        release();

        Assert.True((await pending).IsSuccess);
        repoMock.Verify(
            repository => repository.GetByAppIdAsync("testapp", It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    /// <summary>
    /// A cached verification never carries admission state: the next request decides on the live
    /// registration, so deactivation, callback expiry and secret rotation take effect at once.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_CachedVerification_DoesNotCarryAdmissionState()
    {
        var current = CreateActiveApp();
        var repoMock = new Mock<IAppRegistrationRepository>();
        repoMock.Setup(r => r.GetByAppIdAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(() => current);
        var cache = new AppSecretVerificationCache(
            new ManualTimeProvider(), TimeSpan.FromSeconds(30), 16);
        using var gate = new BcryptWorkGate(2);
        var service = new GatewayValidationService(repoMock.Object, cache, gate);
        var cancellationToken = TestContext.Current.CancellationToken;
        Assert.True((await service.ValidateAsync("testapp", "testsecret", cancellationToken)).IsSuccess);

        var deactivated = CreateActiveApp();
        deactivated.IsActive = false;
        current = deactivated;
        var disabled = await service.ValidateAsync("testapp", "testsecret", cancellationToken);

        var expired = CreateActiveApp();
        expired.CallbackExpiresAt = DateTimeOffset.UtcNow.AddHours(-1);
        current = expired;
        var expiredResult = await service.ValidateAsync("testapp", "testsecret", cancellationToken);

        var rotated = CreateActiveApp("testapp", "a-different-secret");
        current = rotated;
        var rotatedResult = await service.ValidateAsync("testapp", "testsecret", cancellationToken);

        Assert.False(disabled.IsSuccess);
        Assert.Equal("App is disabled", disabled.ErrorMessage);
        Assert.False(expiredResult.IsSuccess);
        Assert.Equal("App registration has expired", expiredResult.ErrorMessage);
        Assert.False(rotatedResult.IsSuccess);
        Assert.Equal("AppSecret mismatch", rotatedResult.ErrorMessage);
        repoMock.Verify(
            repository => repository.GetByAppIdAsync("testapp", It.IsAny<CancellationToken>()),
            Times.Exactly(4));
    }

    /// <summary>
    /// The cache is keyed on the canonical registration AppId, not the request spelling, so a
    /// client that changes the casing of its app id still hits the stored verification and an
    /// invalidation with the canonical id removes it.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_UsesTheCanonicalAppIdForCacheLookupStoreAndInvalidation()
    {
        var app = CreateActiveApp("TestApp", "testsecret");
        var repoMock = CreateAppRegRepoMock(app);
        var cache = new AppSecretVerificationCache(
            new ManualTimeProvider(), TimeSpan.FromSeconds(30), 16);
        using var gate = new BcryptWorkGate(1);
        var service = new GatewayValidationService(repoMock.Object, cache, gate);
        var cancellationToken = TestContext.Current.CancellationToken;

        var first = await service.ValidateAsync("testapp", "testsecret", cancellationToken);
        Assert.True(first.IsSuccess);
        Assert.Equal(app.AppSecretHash, cache.TryGetVerifiedHash("TestApp", "testsecret"));

        // A different request casing shares the canonical entry and skips BCrypt.
        var release = await HoldTheOnlyPermitAsync(gate, cancellationToken);
        var second = await service.ValidateAsync("TESTAPP", "testsecret", cancellationToken)
            .WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
        release();

        Assert.True(second.IsSuccess);
        cache.Invalidate("TestApp");
        Assert.Null(cache.TryGetVerifiedHash("TestApp", "testsecret"));
    }
}
