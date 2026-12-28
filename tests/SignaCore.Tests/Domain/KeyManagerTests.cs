using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;
using Moq;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using SignaCore.Domain.Keys;
using SignaCore.Tests.Host.HealthChecks;
using Xunit;

namespace SignaCore.Tests.Domain;

[Collection(SignaCore.Tests.Domain.Keys.MasterKeyStateCollection.Name)]
public class KeyManagerTests : IDisposable
{
    private const string TestRootSecret = "test_master_key_for_unit_tests_only_32bytes!";
    private string? _previousMasterKey;
    private bool _envVarSet;

    /// <summary>
    /// The single repository mock factory, with <c>GetValidKeysAsync</c> preset to an empty set.
    /// <para>
    /// Moq 4.20 returns null rather than an empty collection by default for
    /// <c>Task&lt;IReadOnlyList&lt;T&gt;&gt;</c>, and KeyManager always calls it during
    /// initialization to refresh the validation key snapshot, so without the preset it would throw
    /// a NullReferenceException. A test that needs a specific return value simply sets it up again
    /// on the mock it is handed.
    /// </para>
    /// </summary>
    private static Mock<ISecurityKeyRepository> CreateKeyRepoMock()
    {
        var mock = new Mock<ISecurityKeyRepository>();
        mock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<SecurityKeyEntity>());
        mock.Setup(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<SecurityKeyEntity>());
        return mock;
    }

    private static Mock<IServiceScopeFactory> CreateMockScopeFactory(
        Mock<ISecurityKeyRepository>? keyRepoMock = null,
        Mock<IUnitOfWork>? unitOfWorkMock = null)
    {
        var scopeFactoryMock = new Mock<IServiceScopeFactory>();
        var scopeMock = new Mock<IServiceScope>();
        var serviceProviderMock = new Mock<IServiceProvider>();

        serviceProviderMock
            .Setup(sp => sp.GetService(typeof(ISecurityKeyRepository)))
            .Returns((keyRepoMock ?? CreateKeyRepoMock()).Object);
        serviceProviderMock
            .Setup(sp => sp.GetService(typeof(IUnitOfWork)))
            .Returns((unitOfWorkMock ?? new Mock<IUnitOfWork>()).Object);

        scopeMock.Setup(s => s.ServiceProvider).Returns(serviceProviderMock.Object);
        scopeFactoryMock.Setup(f => f.CreateScope()).Returns(scopeMock.Object);

        return scopeFactoryMock;
    }

    private void SetEnvironmentMasterKey()
    {
        _previousMasterKey = Environment.GetEnvironmentVariable("RSA_MASTER_KEY");
        Environment.SetEnvironmentVariable("RSA_MASTER_KEY", "test_master_key_for_unit_tests_only_32bytes!");
        _envVarSet = true;
    }

    /// <summary>
    /// The real production encryption implementation, paired with the external root secret from the
    /// bootstrap file. The encryption logic itself is covered by AesGcmPrivateKeyProtectorTests;
    /// here it only exists so KeyManager can run.
    /// </summary>
    private static IPrivateKeyProtector CreateProtector(string rootSecret = TestRootSecret) =>
        new AesGcmPrivateKeyProtector(
            new BootstrapMasterKeyProvider(rootSecret));

    private const int AesNonceSize = 12;
    private const int AesTagSize = 16;

    private static (string encryptedKey, string salt) EncryptPrivateKeyForTest(byte[] pkcs8PrivateKey)
    {
        var masterKey = GetMasterKeyForTest();
        var salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
        var saltBytes = Convert.FromBase64String(salt);

        var encryptKey = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            masterKey,
            32,
            saltBytes,
            Encoding.UTF8.GetBytes(IdentityConstants.PrivateKeyHkdfInfo));

        using var aes = new AesGcm(encryptKey, AesTagSize);
        var nonce = RandomNumberGenerator.GetBytes(AesNonceSize);

        var ciphertext = new byte[pkcs8PrivateKey.Length];
        var tag = new byte[AesTagSize];
        aes.Encrypt(nonce, pkcs8PrivateKey, ciphertext, tag);

        var encryptedKey = Convert.ToBase64String(nonce.Concat(tag).Concat(ciphertext).ToArray());

        return (encryptedKey, salt);
    }

    private static byte[] GetMasterKeyForTest()
    {
        var envKey = TestRootSecret;
        return HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            Encoding.UTF8.GetBytes(envKey),
            32,
            Encoding.UTF8.GetBytes(IdentityConstants.MasterKeyHkdfSalt),
            Encoding.UTF8.GetBytes(IdentityConstants.MasterKeyHkdfInfo));
    }

    [Fact]
    public void Constructor_WithBootstrapMasterKey_Initializes()
    {
        var scopeFactoryMock = CreateMockScopeFactory();
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);

        Assert.NotNull(keyManager);
        Assert.NotNull(keyManager.InitializationCompleted);
    }

    [Fact]
    public async Task GetCurrentKey_WhenKeyExists_ReturnsRsaSecurityKey()
    {
        SetEnvironmentMasterKey();

        var keyEntity = CreateTestSecurityKeyEntity();
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(keyEntity);

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;

        var key = keyManager.GetCurrentKey();

        Assert.NotNull(key);
        Assert.NotNull(key.KeyId);
        Assert.NotEmpty(key.KeyId);
    }

    [Fact]
    public async Task GetCurrentKey_WhenNoKeyExists_GeneratesNewKey()
    {
        SetEnvironmentMasterKey();

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync((SecurityKeyEntity?)null);
        keyRepoMock.Setup(r => r.AddAsync(It.IsAny<SecurityKeyEntity>())).Returns(Task.CompletedTask);

        var unitOfWorkMock = new Mock<IUnitOfWork>();
        unitOfWorkMock.Setup(u => u.SaveChangesAsync(It.IsAny<CancellationToken>())).ReturnsAsync(1);

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock, unitOfWorkMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;

        var key = keyManager.GetCurrentKey();

        Assert.NotNull(key);
        Assert.NotNull(key.KeyId);
        Assert.NotEmpty(key.KeyId);
        keyRepoMock.Verify(r => r.AddAsync(It.Is<SecurityKeyEntity>(k => k.IsActive)), Times.Once);
    }

    [Fact]
    public async Task NeedsKeyRotation_WhenKeyExpired_ReturnsTrue()
    {
        SetEnvironmentMasterKey();

        var keyEntity = CreateTestSecurityKeyEntity(expired: true);
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetLatestKeyAsync()).ReturnsAsync(keyEntity);
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(keyEntity);

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;

        Assert.True(await keyManager.NeedsKeyRotationAsync());
    }

    [Fact]
    public async Task NeedsKeyRotation_WhenKeyNotExpired_ReturnsFalse()
    {
        SetEnvironmentMasterKey();

        var keyEntity = CreateTestSecurityKeyEntity();
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetLatestKeyAsync()).ReturnsAsync(keyEntity);
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(keyEntity);

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;

        Assert.False(await keyManager.NeedsKeyRotationAsync());
    }

    [Fact]
    public async Task NeedsKeyRotation_WhenNoKeyExists_ReturnsTrue()
    {
        SetEnvironmentMasterKey();

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetLatestKeyAsync()).ReturnsAsync((SecurityKeyEntity?)null);
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync((SecurityKeyEntity?)null);
        keyRepoMock.Setup(r => r.AddAsync(It.IsAny<SecurityKeyEntity>())).Returns(Task.CompletedTask);

        var unitOfWorkMock = new Mock<IUnitOfWork>();
        unitOfWorkMock.Setup(u => u.SaveChangesAsync(It.IsAny<CancellationToken>())).ReturnsAsync(1);

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock, unitOfWorkMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;

        Assert.True(await keyManager.NeedsKeyRotationAsync());
    }

    [Fact]
    public async Task RotateKey_WhenActiveKeyHasSufficientLifetime_SkipsRotation()
    {
        SetEnvironmentMasterKey();

        var keyEntity = CreateTestSecurityKeyEntity();
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(keyEntity);
        keyRepoMock.Setup(r => r.GetLatestKeyAsync()).ReturnsAsync(keyEntity);

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;
        var originalKeyId = keyManager.GetCurrentKey().KeyId;

        await keyManager.RotateKeyAsync();

        Assert.Equal(originalKeyId, keyManager.GetCurrentKey().KeyId);
        keyRepoMock.Verify(r => r.AddAsync(It.IsAny<SecurityKeyEntity>()), Times.Never);
    }

    [Fact]
    public async Task RefreshKeys_WhenAnotherInstanceRotated_AdoptsDatabaseActiveKey()
    {
        SetEnvironmentMasterKey();

        var originalKey = CreateTestSecurityKeyEntity();
        originalKey.KeyId = "original-key";
        var replacementKey = CreateTestSecurityKeyEntity();
        replacementKey.KeyId = "replacement-key";

        var activeKey = originalKey;
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => new[] { activeKey });

        var time = new ManualTimeProvider();
        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;
        Assert.Equal("original-key", keyManager.GetCurrentKey().KeyId);

        activeKey = replacementKey;
        // An explicit refresh adopts the rotation without waiting for the freshness TTL.
        await keyManager.RefreshKeysAsync(TestContext.Current.CancellationToken);

        Assert.Equal("replacement-key", keyManager.GetCurrentKey().KeyId);
        Assert.Contains(keyManager.GetValidationKeys(), key => key.KeyId == "replacement-key");
    }

    [Fact]
    public async Task EnsureSigningKey_WithinTtl_DoesNotTouchTheDatabase()
    {
        SetEnvironmentMasterKey();

        var activeKey = CreateTestSecurityKeyEntity();
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(new[] { activeKey });

        var time = new ManualTimeProvider();
        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;

        await keyManager.EnsureSigningKeyAsync(TestContext.Current.CancellationToken);
        await keyManager.EnsureSigningKeyAsync(TestContext.Current.CancellationToken);

        // Only initialization read the repository: both hot-path calls hit the fresh snapshot.
        keyRepoMock.Verify(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>()), Times.Once);
        keyRepoMock.Verify(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()), Times.Once);
        keyRepoMock.Verify(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>()), Times.Once);

        time.Advance(TimeSpan.FromSeconds(61));
        await keyManager.EnsureSigningKeyAsync(TestContext.Current.CancellationToken);

        keyRepoMock.Verify(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
        keyRepoMock.Verify(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
        keyRepoMock.Verify(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
    }

    [Fact]
    public async Task ForceRefreshKeys_WithinTtl_ReadsTheDatabaseImmediately()
    {
        SetEnvironmentMasterKey();

        var activeKey = CreateTestSecurityKeyEntity();
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(new[] { activeKey });

        var time = new ManualTimeProvider();
        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;

        await keyManager.ForceRefreshKeysAsync(TestContext.Current.CancellationToken);

        keyRepoMock.Verify(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
        keyRepoMock.Verify(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
        keyRepoMock.Verify(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
    }

    [Fact]
    public async Task ForceRefreshKeys_RepeatedCallsInsideTheThrottleWindowTouchTheRepositoryOnce()
    {
        SetEnvironmentMasterKey();

        var activeKey = CreateTestSecurityKeyEntity();
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(new[] { activeKey });

        var time = new ManualTimeProvider();
        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;

        await keyManager.ForceRefreshKeysAsync(TestContext.Current.CancellationToken);
        await keyManager.ForceRefreshKeysAsync(TestContext.Current.CancellationToken);
        await keyManager.ForceRefreshKeysAsync(TestContext.Current.CancellationToken);

        // One forced refresh ran; the two requests inside the throttle window returned without I/O.
        keyRepoMock.Verify(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
        keyRepoMock.Verify(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
        keyRepoMock.Verify(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));

        time.Advance(TimeSpan.FromSeconds(IdentityConstants.KeyForcedRefreshMinIntervalSeconds + 1));
        await keyManager.ForceRefreshKeysAsync(TestContext.Current.CancellationToken);

        keyRepoMock.Verify(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>()), Times.Exactly(3));
        keyRepoMock.Verify(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(3));
        keyRepoMock.Verify(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(3));
    }

    [Fact]
    public async Task RefreshKeys_ExplicitRefreshIsNeverThrottled_AndTheHotPathStillSkipsFreshSnapshots()
    {
        SetEnvironmentMasterKey();

        var activeKey = CreateTestSecurityKeyEntity();
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(new[] { activeKey });

        var time = new ManualTimeProvider();
        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;

        // The first forced call takes the throttle slot; the second one inside the window does no I/O.
        await keyManager.ForceRefreshKeysAsync(TestContext.Current.CancellationToken);
        await keyManager.ForceRefreshKeysAsync(TestContext.Current.CancellationToken);

        // An explicit refresh inside the forced window still reads the database.
        await keyManager.RefreshKeysAsync(TestContext.Current.CancellationToken);
        keyRepoMock.Verify(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>()), Times.Exactly(3));

        // The signing hot path sees a fresh snapshot and does no I/O.
        await keyManager.EnsureSigningKeyAsync(TestContext.Current.CancellationToken);
        keyRepoMock.Verify(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>()), Times.Exactly(3));

        // After the TTL the hot path reconciles even inside the forced window.
        time.Advance(TimeSpan.FromSeconds(61));
        await keyManager.EnsureSigningKeyAsync(TestContext.Current.CancellationToken);
        keyRepoMock.Verify(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>()), Times.Exactly(4));
    }

    [Fact]
    public async Task SyncActiveKey_WhenTheDatabaseActiveKeyIsUnchanged_DoesNotReloadTheRing()
    {
        SetEnvironmentMasterKey();

        var activeKey = CreateTestSecurityKeyEntity();
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(new[] { activeKey });

        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance);
        await keyManager.InitializationCompleted;

        await keyManager.SyncActiveKeyAsync(TestContext.Current.CancellationToken);

        // Initialization plus the active-key probe; the ring itself was not reloaded.
        keyRepoMock.Verify(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
        keyRepoMock.Verify(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()), Times.Once);
        keyRepoMock.Verify(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task SyncActiveKey_WhenAnotherInstanceRotated_ReloadsTheRingImmediately()
    {
        SetEnvironmentMasterKey();

        var originalKey = CreateTestSecurityKeyEntity();
        originalKey.KeyId = "original-key";
        var replacementKey = CreateTestSecurityKeyEntity();
        replacementKey.KeyId = "replacement-key";

        var activeKey = originalKey;
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => new[] { activeKey });

        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance);
        await keyManager.InitializationCompleted;
        Assert.Equal("original-key", keyManager.GetCurrentKey().KeyId);

        activeKey = replacementKey;
        await keyManager.SyncActiveKeyAsync(TestContext.Current.CancellationToken);

        Assert.Equal("replacement-key", keyManager.GetCurrentKey().KeyId);
        Assert.Contains(keyManager.GetValidationKeys(), key => key.KeyId == "replacement-key");
    }

    [Fact]
    public async Task GetLogoutHintValidationKeys_UsesSnapshotAndFiltersRetiredWindow()
    {
        SetEnvironmentMasterKey();

        var activeKey = CreateTestSecurityKeyEntity();
        activeKey.KeyId = "current-key";

        var retiredWithinWindow = CreateTestSecurityKeyEntity(expiresInDays: 1);
        retiredWithinWindow.KeyId = "retired-within-window";
        retiredWithinWindow.ExpiresAt = DateTimeOffset.UtcNow.AddHours(-10);

        var retiredTooLongAgo = CreateTestSecurityKeyEntity(expiresInDays: 1);
        retiredTooLongAgo.KeyId = "retired-too-long-ago";
        retiredTooLongAgo.ExpiresAt =
            DateTimeOffset.UtcNow.AddHours(-IdentityConstants.LogoutHintRetiredKeyHours - 1);

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync()).ReturnsAsync(new[] { activeKey });
        keyRepoMock.Setup(r => r.GetLogoutHintKeysAsync())
            .ReturnsAsync(new[] { activeKey, retiredWithinWindow, retiredTooLongAgo });

        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance);
        await keyManager.InitializationCompleted;

        var keyIds = keyManager.GetLogoutHintValidationKeys().Select(key => key.KeyId).ToList();

        Assert.Contains("current-key", keyIds);
        Assert.Contains("retired-within-window", keyIds);
        Assert.DoesNotContain("retired-too-long-ago", keyIds);

        // Reading the logout-hint set is a pure snapshot read.
        keyRepoMock.Verify(r => r.GetLogoutHintKeysAsync(), Times.Once);
        keyRepoMock.Verify(r => r.GetValidKeysAsync(), Times.Once);
    }

    [Fact]
    public async Task RotateKey_WhenKeyNeedsRotation_GeneratesNewKey()
    {
        SetEnvironmentMasterKey();

        var oldKey = CreateTestSecurityKeyEntity(expiresInDays: 5);
        oldKey.KeyId = "old-key";

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(oldKey);
        keyRepoMock.Setup(r => r.AddAsync(It.IsAny<SecurityKeyEntity>())).Returns(Task.CompletedTask);

        var unitOfWorkMock = new Mock<IUnitOfWork>();
        unitOfWorkMock.Setup(u => u.SaveChangesAsync(It.IsAny<CancellationToken>())).ReturnsAsync(1);

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock, unitOfWorkMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;

        await keyManager.RotateKeyAsync();

        var newKey = keyManager.GetCurrentKey();
        Assert.NotNull(newKey);
        Assert.NotEqual("old-key", newKey.KeyId);
        keyRepoMock.Verify(r => r.AddAsync(It.Is<SecurityKeyEntity>(k => k.IsActive)), Times.Once);
    }

    [Fact]
    public async Task RotateKey_DeactivatesOldKey()
    {
        SetEnvironmentMasterKey();

        var oldKey = CreateTestSecurityKeyEntity(expiresInDays: 5);
        oldKey.KeyId = "old-key-to-deactivate";

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(oldKey);
        keyRepoMock.Setup(r => r.DeactivateAllActiveAsync()).ReturnsAsync(1);
        keyRepoMock.Setup(r => r.AddAsync(It.IsAny<SecurityKeyEntity>())).Returns(Task.CompletedTask);

        var unitOfWorkMock = new Mock<IUnitOfWork>();
        unitOfWorkMock.Setup(u => u.SaveChangesAsync(It.IsAny<CancellationToken>())).ReturnsAsync(1);

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock, unitOfWorkMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;

        await keyManager.RotateKeyAsync();

        keyRepoMock.Verify(r => r.DeactivateAllActiveAsync(), Times.Once);
        unitOfWorkMock.Verify(u => u.SaveChangesAsync(It.IsAny<CancellationToken>()), Times.AtLeastOnce);
    }

    /// <summary>
    /// Once a key has expired, <c>GetActiveKeyAsync</c> returns null because it filters on
    /// <c>ExpiresAt &gt; now</c>. Deactivation therefore has to go through
    /// <c>DeactivateAllActiveAsync</c>: otherwise the old row stays stuck at IsActive=true, and
    /// since <c>RemoveExpiredInactiveAsync</c> only deletes !IsActive rows, every rotation would
    /// leave behind one more zombie row that can never be cleaned up.
    /// </summary>
    [Fact]
    public async Task RotateKey_WhenActiveKeyAlreadyExpired_StillDeactivatesStaleRows()
    {
        SetEnvironmentMasterKey();

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync((SecurityKeyEntity?)null);
        keyRepoMock.Setup(r => r.DeactivateAllActiveAsync()).ReturnsAsync(1);
        keyRepoMock.Setup(r => r.AddAsync(It.IsAny<SecurityKeyEntity>())).Returns(Task.CompletedTask);

        var unitOfWorkMock = new Mock<IUnitOfWork>();
        unitOfWorkMock.Setup(u => u.SaveChangesAsync(It.IsAny<CancellationToken>())).ReturnsAsync(1);

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock, unitOfWorkMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;

        await keyManager.RotateKeyAsync();

        keyRepoMock.Verify(r => r.DeactivateAllActiveAsync(), Times.Once);
        keyRepoMock.Verify(r => r.AddAsync(It.Is<SecurityKeyEntity>(k => k.IsActive)), Times.AtLeastOnce);
    }

    [Fact]
    public async Task AsyncOperations_PropagateTheCallerCancellationToken()
    {
        SetEnvironmentMasterKey();

        using var cancellationSource = new CancellationTokenSource();
        var cancellationToken = cancellationSource.Token;
        var activeKey = CreateTestSecurityKeyEntity(expiresInDays: 1);
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(cancellationToken)).ReturnsAsync(new[] { activeKey });
        keyRepoMock.Setup(r => r.GetLogoutHintKeysAsync(cancellationToken)).ReturnsAsync(Array.Empty<SecurityKeyEntity>());
        keyRepoMock.Setup(r => r.GetLatestKeyAsync(cancellationToken)).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(cancellationToken)).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.DeactivateAllActiveAsync(cancellationToken)).ReturnsAsync(1);
        keyRepoMock.Setup(r => r.AddAsync(It.IsAny<SecurityKeyEntity>(), cancellationToken))
            .Returns(Task.CompletedTask);

        var unitOfWorkMock = new Mock<IUnitOfWork>();
        unitOfWorkMock.Setup(u => u.SaveChangesAsync(cancellationToken)).ReturnsAsync(1);
        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock, unitOfWorkMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance);
        await keyManager.InitializationCompleted;

        await keyManager.GetValidKeysAsync(cancellationToken);
        // Within the TTL this is a no-op and must not touch the database.
        await keyManager.EnsureSigningKeyAsync(cancellationToken);
        await keyManager.ForceRefreshKeysAsync(cancellationToken);
        Assert.True(await keyManager.NeedsKeyRotationAsync(cancellationToken));
        await keyManager.RotateKeyAsync(cancellationToken);

        keyRepoMock.Verify(r => r.GetValidKeysAsync(cancellationToken), Times.Exactly(3));
        keyRepoMock.Verify(r => r.GetLogoutHintKeysAsync(cancellationToken), Times.Exactly(2));
        keyRepoMock.Verify(r => r.GetLatestKeyAsync(cancellationToken), Times.Once);
        keyRepoMock.Verify(r => r.GetActiveKeyAsync(cancellationToken), Times.Exactly(2));
        keyRepoMock.Verify(r => r.DeactivateAllActiveAsync(cancellationToken), Times.Once);
        keyRepoMock.Verify(
            r => r.AddAsync(It.IsAny<SecurityKeyEntity>(), cancellationToken),
            Times.Once);
        unitOfWorkMock.Verify(u => u.SaveChangesAsync(cancellationToken), Times.Once);
    }

    /// <summary>
    /// Regression: rotation has to trigger <b>before</b> the key expires (SPEC AC-FR-04/05: rotate
    /// once less than half the lifetime remains). The earlier implementation used
    /// <c>ExpiresAt &lt; now</c> and only returned true after expiry, and since JWKS publishes
    /// unexpired keys only, JWKS returned an empty array between expiry and the next CleanupWorker
    /// tick, failing validation for every downstream consumer.
    /// </summary>
    [Fact]
    public async Task NeedsKeyRotation_WhenKeyPastHalfLifeButNotExpired_ReturnsTrue()
    {
        SetEnvironmentMasterKey();

        // A key with a 30-day lifetime has 10 days left: past its half-life, but far from expired.
        var keyEntity = CreateTestSecurityKeyEntity(expiresInDays: 10);
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetLatestKeyAsync()).ReturnsAsync(keyEntity);
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(keyEntity);

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;

        Assert.True(await keyManager.NeedsKeyRotationAsync());
    }

    /// <summary>
    /// The snapshot behind <c>IssuerSigningKeyResolver</c> has to contain every unexpired key, not
    /// only the current signing key. Otherwise, at the moment of a rotation this service would
    /// reject tokens it had just issued under the previous key and that are still within their
    /// lifetime, while downstream microservices went on accepting them.
    /// </summary>
    [Fact]
    public async Task GetValidationKeys_ReturnsAllValidKeys_NotOnlyCurrentKey()
    {
        SetEnvironmentMasterKey();

        var activeKey = CreateTestSecurityKeyEntity();
        activeKey.KeyId = "current-key";

        var retiredButValidKey = CreateTestSecurityKeyEntity(expiresInDays: 12);
        retiredButValidKey.KeyId = "retired-but-still-valid";
        retiredButValidKey.IsActive = false;

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync())
            .ReturnsAsync(new[] { activeKey, retiredButValidKey });

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;

        var validationKeys = keyManager.GetValidationKeys();

        Assert.Equal(2, validationKeys.Count);
        Assert.Contains(validationKeys, k => k.KeyId == "current-key");
        Assert.Contains(validationKeys, k => k.KeyId == "retired-but-still-valid");
    }

    /// <summary>
    /// The validation key snapshot lives on a singleton for the lifetime of the process, and
    /// validation only needs public keys, so there is no reason for private key material to stay
    /// resident in it. Exporting the private parameters is expected to throw
    /// CryptographicException.
    /// </summary>
    [Fact]
    public async Task GetValidationKeys_ContainsPublicKeysOnly()
    {
        SetEnvironmentMasterKey();

        var activeKey = CreateTestSecurityKeyEntity();
        activeKey.KeyId = "public-only-check";

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync()).ReturnsAsync(new[] { activeKey });

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock);
        var logger = NullLogger<KeyManager>.Instance;

        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), logger);
        await keyManager.InitializationCompleted;

        var rsaKey = Assert.IsType<RsaSecurityKey>(Assert.Single(keyManager.GetValidationKeys()));

        // The public key is usable, which is what validation needs.
        var publicParameters = rsaKey.Rsa!.ExportParameters(includePrivateParameters: false);
        Assert.NotNull(publicParameters.Modulus);
        Assert.NotNull(publicParameters.Exponent);

        // The private key is not there. ThrowsAny rather than Throws: the latter requires an exact
        // exception type, and Windows (RSACng) and Linux (RSAOpenSsl) may throw different subclasses
        // of CryptographicException. CI runs on Linux and local development on Windows, so an exact
        // match would make this test fail for no reason when the platform changes.
        Assert.ThrowsAny<CryptographicException>(
            () => rsaKey.Rsa!.ExportParameters(includePrivateParameters: true));
    }

    /// <summary>
    /// The current signing key must be in the validation set at all times. <c>RotateKeyAsync</c>
    /// calls <c>SetCurrentKey</c> before refreshing the snapshot, so a failed refresh leaves the
    /// snapshot on old content that does not contain the current key. That snapshot is not empty,
    /// so the empty-snapshot fallback does not help: the service would reject every token it has
    /// just issued, with the exception swallowed into a single CleanupWorker log line.
    /// </summary>
    [Fact]
    public async Task GetValidationKeys_AlwaysIncludesCurrentKey_EvenWhenSnapshotIsStale()
    {
        SetEnvironmentMasterKey();

        var currentKey = CreateTestSecurityKeyEntity();
        currentKey.KeyId = "current-signing-key";

        var staleEntry = CreateTestSecurityKeyEntity(expiresInDays: 20);
        staleEntry.KeyId = "stale-snapshot-entry";

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(currentKey);
        // A non-empty snapshot that does not contain the current signing key: the stale snapshot
        // left behind by a failed refresh.
        keyRepoMock.Setup(r => r.GetValidKeysAsync()).ReturnsAsync(new[] { staleEntry });

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock);
        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), NullLogger<KeyManager>.Instance);
        await keyManager.InitializationCompleted;

        var keyIds = keyManager.GetValidationKeys().Select(k => k.KeyId).ToList();

        Assert.Contains("current-signing-key", keyIds);
        Assert.Contains("stale-snapshot-entry", keyIds);
    }

    /// <summary>
    /// JwksMapper.ToJwk requires <c>RsaSecurityKey.Rsa</c> to be non-null (see JwksMapperTests).
    /// Taking the shortcut of <c>new RsaSecurityKey(RSAParameters)</c> for the public key copy would
    /// leave that property null and make the JWKS endpoint return 500.
    /// </summary>
    [Fact]
    public async Task GetValidationKeys_KeysExposeRsaInstance_ForJwksMapper()
    {
        SetEnvironmentMasterKey();

        var activeKey = CreateTestSecurityKeyEntity();
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync()).ReturnsAsync(new[] { activeKey });

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock);
        var keyManager = new KeyManager(scopeFactoryMock.Object, CreateProtector(), NullLogger<KeyManager>.Instance);
        await keyManager.InitializationCompleted;

        var rsaKey = Assert.IsType<RsaSecurityKey>(Assert.Single(keyManager.GetValidationKeys()));
        Assert.NotNull(rsaKey.Rsa);
    }

    [Fact]
    public async Task Initialization_WhenMasterKeyIsWrong_FailsClosedWithoutChangingStoredKeys()
    {
        var corruptedEntity = CreateTestSecurityKeyEntity();

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync()).ReturnsAsync(corruptedEntity);

        var scopeFactoryMock = CreateMockScopeFactory(keyRepoMock);
        var logger = new TestLogger<KeyManager>();

        var keyManager = new KeyManager(
            scopeFactoryMock.Object,
            CreateProtector("DIFFERENT_test_master_key_for_unit_tests!!"),
            logger);
        var exception = await Assert.ThrowsAsync<CryptographicException>(
            () => keyManager.InitializationCompleted);

        Assert.Contains("could not be decrypted", exception.Message, StringComparison.Ordinal);
        Assert.Contains(logger.Entries, entry =>
            entry.LogLevel == LogLevel.Error &&
            entry.Message.Contains("failing closed", StringComparison.Ordinal));
        keyRepoMock.Verify(r => r.DeactivateAllActiveAsync(), Times.Never);
        keyRepoMock.Verify(r => r.AddAsync(It.IsAny<SecurityKeyEntity>()), Times.Never);
    }

    [Fact]
    public async Task GetValidationKeys_ExcludesExpiredKeysAtReadTime_AndRejectsTokensSignedWithThem()
    {
        SetEnvironmentMasterKey();

        var time = new ManualTimeProvider();
        var activeKey = CreateTestSecurityKeyEntity();
        activeKey.KeyId = "expiring-key";
        activeKey.ExpiresAt = time.GetUtcNow().AddMinutes(5);

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { activeKey });
        keyRepoMock.Setup(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { activeKey });

        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;

        var handler = new JwtSecurityTokenHandler();
        var token = handler.WriteToken(new JwtSecurityToken(
            new JwtHeader(new SigningCredentials(keyManager.GetCurrentKey(), "RS256")),
            new JwtPayload(
                "https://issuer.unit.test",
                "unit-audience",
                [new Claim("sub", Guid.NewGuid().ToString("D"))],
                notBefore: null,
                expires: DateTime.UtcNow.AddHours(1),
                issuedAt: DateTime.UtcNow)));

        TokenValidationParameters ValidationParameters(IReadOnlyList<SecurityKey> keys) => new()
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
            IssuerSigningKeys = keys,
            ValidAlgorithms = ["RS256"]
        };

        var beforeExpiry = keyManager.GetValidationKeys();
        Assert.Contains(beforeExpiry, key => key.KeyId == "expiring-key");
        Assert.NotNull(handler.ValidateToken(token, ValidationParameters(beforeExpiry), out _));

        time.Advance(TimeSpan.FromMinutes(10));

        // The snapshot was not refreshed, but read-time expiry filtering drops the key: JWKS
        // never publishes it and validation no longer accepts tokens signed with it.
        var afterExpiry = keyManager.GetValidationKeys();
        Assert.DoesNotContain(afterExpiry, key => key.KeyId == "expiring-key");
        Assert.ThrowsAny<SecurityTokenException>(
            () => handler.ValidateToken(token, ValidationParameters(afterExpiry), out _));
    }

    [Fact]
    public async Task GetLogoutHintValidationKeys_DoesNotAppendAnExpiredCurrentKey()
    {
        SetEnvironmentMasterKey();

        var time = new ManualTimeProvider();
        var activeKey = CreateTestSecurityKeyEntity();
        activeKey.KeyId = "expiring-current-key";
        activeKey.ExpiresAt = time.GetUtcNow().AddMinutes(5);

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(activeKey);
        // The snapshot is empty (the stale state after a failed refresh), so only the
        // current-key fallback could add the key to the logout-hint set.
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<SecurityKeyEntity>());
        keyRepoMock.Setup(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<SecurityKeyEntity>());

        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;

        Assert.Contains(
            keyManager.GetLogoutHintValidationKeys(),
            key => key.KeyId == "expiring-current-key");

        time.Advance(TimeSpan.FromMinutes(10));

        Assert.DoesNotContain(
            keyManager.GetLogoutHintValidationKeys(),
            key => key.KeyId == "expiring-current-key");
    }

    [Fact]
    public async Task SyncActiveKey_WhenTheSnapshotContainsAnExpiredKey_ReloadsTheRing()
    {
        SetEnvironmentMasterKey();

        var time = new ManualTimeProvider();
        var activeKey = CreateTestSecurityKeyEntity();
        activeKey.KeyId = "active-key";
        activeKey.ExpiresAt = time.GetUtcNow().AddDays(30);
        var retiringKey = CreateTestSecurityKeyEntity();
        retiringKey.KeyId = "retiring-key";
        retiringKey.ExpiresAt = time.GetUtcNow().AddMinutes(5);

        var validKeys = new[] { activeKey, retiringKey };
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => validKeys);
        keyRepoMock.Setup(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => validKeys);

        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;
        Assert.Contains(keyManager.GetValidationKeys(), key => key.KeyId == "retiring-key");

        time.Advance(TimeSpan.FromMinutes(10));
        validKeys = new[] { activeKey };
        await keyManager.SyncActiveKeyAsync(TestContext.Current.CancellationToken);

        Assert.DoesNotContain(keyManager.GetValidationKeys(), key => key.KeyId == "retiring-key");
        keyRepoMock.Verify(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
    }

    [Fact]
    public async Task SyncActiveKey_WhenTheActiveKeyProbeReturnsNull_ReloadsTheRing()
    {
        SetEnvironmentMasterKey();

        var time = new ManualTimeProvider();
        var activeKey = CreateTestSecurityKeyEntity();
        activeKey.KeyId = "active-key";
        activeKey.ExpiresAt = time.GetUtcNow().AddDays(30);

        SecurityKeyEntity? probedActive = activeKey;
        var validKeys = new[] { activeKey };
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => probedActive);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => validKeys);
        keyRepoMock.Setup(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => validKeys);

        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;

        probedActive = null;
        validKeys = Array.Empty<SecurityKeyEntity>();
        await keyManager.SyncActiveKeyAsync(TestContext.Current.CancellationToken);

        keyRepoMock.Verify(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
        keyRepoMock.Verify(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
    }

    [Fact]
    public async Task SyncActiveKey_WhenOnlyTheCurrentKeyIsExpired_DoesNotReloadTheRing()
    {
        SetEnvironmentMasterKey();

        var time = new ManualTimeProvider();
        var currentKey = CreateTestSecurityKeyEntity();
        currentKey.KeyId = "expiring-current-key";
        currentKey.ExpiresAt = time.GetUtcNow().AddMinutes(5);
        var validKey = CreateTestSecurityKeyEntity();
        validKey.KeyId = "still-valid-key";
        validKey.ExpiresAt = time.GetUtcNow().AddDays(30);

        var validKeys = new[] { currentKey, validKey };
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(currentKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => validKeys);
        keyRepoMock.Setup(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => validKeys);

        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;

        time.Advance(TimeSpan.FromMinutes(10));
        // The real repository filters expired rows, so a refresh leaves the snapshot with the
        // still-valid key while the held current key remains expired.
        validKeys = new[] { validKey };
        await keyManager.RefreshKeysAsync(TestContext.Current.CancellationToken);
        Assert.DoesNotContain(keyManager.GetValidationKeys(), key => key.KeyId == "expiring-current-key");

        await keyManager.SyncActiveKeyAsync(TestContext.Current.CancellationToken);

        keyRepoMock.Verify(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
        Assert.Contains(keyManager.GetValidationKeys(), key => key.KeyId == "still-valid-key");
    }

    [Fact]
    public async Task GetValidationKeys_ReusesCachedListUntilTheEarliestEntryExpires()
    {
        SetEnvironmentMasterKey();

        var time = new ManualTimeProvider();
        var activeKey = CreateTestSecurityKeyEntity();
        activeKey.KeyId = "expiring-key";
        activeKey.ExpiresAt = time.GetUtcNow().AddMinutes(5);
        var laterKey = CreateTestSecurityKeyEntity();
        laterKey.KeyId = "later-key";
        laterKey.ExpiresAt = time.GetUtcNow().AddHours(1);

        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { activeKey, laterKey });
        keyRepoMock.Setup(r => r.GetLogoutHintKeysAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { activeKey, laterKey });

        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;

        var first = keyManager.GetValidationKeys();
        Assert.Same(first, keyManager.GetValidationKeys());

        time.Advance(TimeSpan.FromMinutes(6));
        var afterExpiry = keyManager.GetValidationKeys();
        Assert.NotSame(first, afterExpiry);
        Assert.DoesNotContain(afterExpiry, key => key.KeyId == "expiring-key");
        Assert.Contains(afterExpiry, key => key.KeyId == "later-key");
        Assert.Same(afterExpiry, keyManager.GetValidationKeys());
    }

    [Fact]
    public async Task ForceRefreshKeys_AdoptsAKeyRotatedByAnotherInstance_ThenHonorsTheThrottleWindow()
    {
        SetEnvironmentMasterKey();

        var originalKey = CreateTestSecurityKeyEntity();
        originalKey.KeyId = "original-key";
        var replacementKey = CreateTestSecurityKeyEntity();
        replacementKey.KeyId = "replacement-key";
        var laterKey = CreateTestSecurityKeyEntity();
        laterKey.KeyId = "later-key";

        var activeKey = originalKey;
        var validKeys = new[] { originalKey };
        var keyRepoMock = CreateKeyRepoMock();
        keyRepoMock.Setup(r => r.GetActiveKeyAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => activeKey);
        keyRepoMock.Setup(r => r.GetValidKeysAsync(It.IsAny<CancellationToken>())).ReturnsAsync(() => validKeys);

        var time = new ManualTimeProvider();
        var keyManager = new KeyManager(
            CreateMockScopeFactory(keyRepoMock).Object,
            CreateProtector(),
            NullLogger<KeyManager>.Instance,
            time,
            TimeSpan.FromSeconds(60));
        await keyManager.InitializationCompleted;
        Assert.Equal("original-key", keyManager.GetCurrentKey().KeyId);

        // An unknown kid causes a forced reconcile, which adopts the key the other instance rotated.
        activeKey = replacementKey;
        validKeys = new[] { replacementKey };
        await keyManager.ForceRefreshKeysAsync(TestContext.Current.CancellationToken);

        Assert.Equal("replacement-key", keyManager.GetCurrentKey().KeyId);
        Assert.Contains(keyManager.GetValidationKeys(), key => key.KeyId == "replacement-key");

        // A second rotation inside the throttle window is not observed yet.
        activeKey = laterKey;
        validKeys = new[] { laterKey };
        await keyManager.ForceRefreshKeysAsync(TestContext.Current.CancellationToken);
        Assert.Equal("replacement-key", keyManager.GetCurrentKey().KeyId);

        time.Advance(TimeSpan.FromSeconds(IdentityConstants.KeyForcedRefreshMinIntervalSeconds + 1));
        await keyManager.ForceRefreshKeysAsync(TestContext.Current.CancellationToken);

        Assert.Equal("later-key", keyManager.GetCurrentKey().KeyId);
        Assert.Contains(keyManager.GetValidationKeys(), key => key.KeyId == "later-key");
    }

    public void Dispose()
    {
        if (_envVarSet)
        {
            Environment.SetEnvironmentVariable("RSA_MASTER_KEY", _previousMasterKey);
        }

    }

    private static SecurityKeyEntity CreateTestSecurityKeyEntity(bool expired = false, int expiresInDays = 30)
    {
        using var rsa = RSA.Create(2048);
        var parameters = rsa.ExportParameters(true);
        var pkcs8 = rsa.ExportPkcs8PrivateKey();
        var (encryptedKey, salt) = EncryptPrivateKeyForTest(pkcs8);

        return new SecurityKeyEntity
        {
            Id = Guid.NewGuid(),
            KeyId = "test-key-id",
            PublicKeyExponent = Convert.ToBase64String(parameters.Exponent!),
            PublicKeyModulus = Convert.ToBase64String(parameters.Modulus!),
            EncryptedPrivateKeyParams = encryptedKey,
            EncryptionSalt = salt,
            CreatedAt = expired ? DateTimeOffset.UtcNow.AddDays(-40) : DateTimeOffset.UtcNow,
            ExpiresAt = expired ? DateTimeOffset.UtcNow.AddDays(-10) : DateTimeOffset.UtcNow.AddDays(expiresInDays),
            IsActive = true
        };
    }

    private class TestLogger<T> : ILogger<T>
    {
        public List<(LogLevel LogLevel, string Message, Exception? Exception)> Entries { get; } = new();

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Entries.Add((logLevel, formatter(state, exception), exception));
        }
    }
}
