using System.Data.Common;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using Xunit;

namespace SignaCore.Tests.Database;

public sealed class RepositoryCancellationTests
{
    private static readonly CancellationToken CanceledToken = new(canceled: true);

    [Fact]
    public async Task AccountRepository_PreCanceledAdd_DoesNotStageAccount()
    {
        await using var database = await TestDatabase.CreateAsync();
        var repository = new AccountRepository(database.Context);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await repository.AddAsync(CreateAccount(), CanceledToken));

        Assert.Empty(database.Context.Accounts.Local);
        Assert.Empty(await database.Context.Accounts.AsNoTracking()
            .ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AppExchangeTrustRepository_PreCanceledAdd_DoesNotCreateTrust()
    {
        await using var database = await TestDatabase.CreateAsync();
        var app = CreateApp("accepting-app");
        var sourceApp = CreateApp("source-app");
        database.Context.AppRegistrations.AddRange(app, sourceApp);
        await database.Context.SaveChangesAsync(TestContext.Current.CancellationToken);
        database.Context.ChangeTracker.Clear();
        var repository = new AppExchangeTrustRepository(database.Context);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await repository.AddAsync(app, sourceApp, approvedBy: null, CanceledToken));

        Assert.Empty(await database.Context.AppExchangeTrusts.AsNoTracking()
            .ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AppRegistrationRepository_PreCanceledAdd_DoesNotStageApplication()
    {
        await using var database = await TestDatabase.CreateAsync();
        var repository = new AppRegistrationRepository(database.Context);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await repository.AddAsync(CreateApp("canceled-app"), CanceledToken));

        Assert.Empty(database.Context.AppRegistrations.Local);
        Assert.Empty(await database.Context.AppRegistrations.AsNoTracking()
            .ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AuthorizationRequestRepository_PreCanceledAdd_DoesNotStageRequest()
    {
        await using var database = await TestDatabase.CreateAsync();
        var repository = new AuthorizationRequestRepository(database.Context);
        var request = new AuthorizationRequestEntity
        {
            Id = Guid.NewGuid(),
            HandleDigest = LoginHandleDigest.Compute(
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            AppRegistrationId = Guid.NewGuid(),
            RedirectUri = "https://client.example.com/callback",
            Scope = "openid",
            State = "cancellation-test-state-value",
            Nonce = "cancellation-test-nonce-value",
            CodeChallenge = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(
                IdentityConstants.LoginHandleLifetimeMinutes)
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await repository.AddAsync(request, CanceledToken));

        Assert.Empty(database.Context.AuthorizationRequests.Local);
        Assert.Empty(await database.Context.AuthorizationRequests.AsNoTracking()
            .ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task LoginAttemptRepository_PreCanceledFailure_DoesNotCreateAttempt()
    {
        await using var database = await TestDatabase.CreateAsync();
        var repository = new LoginAttemptRepository(database.Context);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await repository.RecordFailureAsync(
                "canceled-user",
                DateTimeOffset.UtcNow,
                CanceledToken));

        Assert.Empty(await database.Context.LoginAttempts.AsNoTracking()
            .ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task LoginHistoryRepository_PreCanceledAdd_DoesNotStageHistory()
    {
        await using var database = await TestDatabase.CreateAsync();
        var repository = new LoginHistoryRepository(database.Context);
        var history = new LoginHistoryEntity
        {
            Id = Guid.NewGuid(),
            Username = "canceled-user",
            AuthMethod = "test",
            EventType = "test",
            CreatedAt = DateTimeOffset.UtcNow
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await repository.AddAsync(history, CanceledToken));

        Assert.Empty(database.Context.LoginHistories.Local);
        Assert.Empty(await database.Context.LoginHistories.AsNoTracking()
            .ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task OtpRepository_PreCanceledConsume_DoesNotConsumeOtp()
    {
        await using var database = await TestDatabase.CreateAsync();
        var app = CreateApp("otp-app");
        var now = DateTimeOffset.UtcNow;
        database.Context.AppRegistrations.Add(app);
        database.Context.Otps.Add(new OtpEntity
        {
            Id = Guid.NewGuid(),
            AppRegistrationId = app.Id,
            Phone = "test-phone",
            CodeMac = "test-code-mac",
            Status = OtpStatus.Sent,
            ExpiresAt = now.AddMinutes(5),
            LockoutUntil = DateTimeOffset.UnixEpoch,
            HourWindowStartedAt = now,
            DayWindowStartedAt = now,
            Provider = "Test",
            ProfileKey = "test",
            CreatedAt = now
        });
        await database.Context.SaveChangesAsync(TestContext.Current.CancellationToken);
        database.Context.ChangeTracker.Clear();
        var repository = new OtpRepository(database.Context);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await repository.TryConsumeAsync(
                app.Id,
                "test-phone",
                "test-code-mac",
                now,
                maxAttempts: 5,
                CanceledToken));

        var stored = await database.Context.Otps.AsNoTracking()
            .SingleAsync(TestContext.Current.CancellationToken);
        Assert.Equal(OtpStatus.Sent, stored.Status);
    }

    [Fact]
    public async Task PasswordCredentialRepository_PreCanceledAdd_DoesNotStageCredential()
    {
        await using var database = await TestDatabase.CreateAsync();
        var repository = new PasswordCredentialRepository(database.Context);
        var credential = new PasswordCredentialEntity
        {
            Id = Guid.NewGuid(),
            AccountId = Guid.NewGuid(),
            Username = "canceled-user",
            PasswordHash = "not-persisted",
            CreatedAt = DateTimeOffset.UtcNow
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await repository.AddAsync(credential, CanceledToken));

        Assert.Empty(database.Context.PasswordCredentials.Local);
        Assert.Empty(await database.Context.PasswordCredentials.AsNoTracking()
            .ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task SecurityKeyRepository_PreCanceledDeactivation_DoesNotDeactivateKey()
    {
        await using var database = await TestDatabase.CreateAsync();
        var key = new SecurityKeyEntity
        {
            Id = Guid.NewGuid(),
            KeyId = "cancellation-test-key",
            PublicKeyExponent = "test",
            PublicKeyModulus = "test",
            EncryptedPrivateKeyParams = "test",
            EncryptionSalt = "test",
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(1),
            IsActive = true
        };
        database.Context.SecurityKeys.Add(key);
        await database.Context.SaveChangesAsync(TestContext.Current.CancellationToken);
        database.Context.ChangeTracker.Clear();
        var repository = new SecurityKeyRepository(database.Context);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await repository.DeactivateAllActiveAsync(CanceledToken));

        var stored = await database.Context.SecurityKeys.AsNoTracking()
            .SingleAsync(TestContext.Current.CancellationToken);
        Assert.True(stored.IsActive);
    }

    [Fact]
    public async Task UserLoginRepository_PreCanceledAdd_DoesNotStageLogin()
    {
        await using var database = await TestDatabase.CreateAsync();
        var repository = new UserLoginRepository(database.Context);
        var login = new UserLoginEntity
        {
            Id = Guid.NewGuid(),
            AccountId = Guid.NewGuid(),
            ProviderName = "Test",
            ProviderUserId = "test-user"
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await repository.AddAsync(login, CanceledToken));

        Assert.Empty(database.Context.UserLogins.Local);
        Assert.Empty(await database.Context.UserLogins.AsNoTracking()
            .ToListAsync(TestContext.Current.CancellationToken));
    }

    private static AccountEntity CreateAccount() => new()
    {
        Id = Guid.NewGuid(),
        IsActive = true,
        CreatedAt = DateTimeOffset.UtcNow
    };

    private static AppRegistrationEntity CreateApp(string appId) => new()
    {
        Id = Guid.NewGuid(),
        AppId = appId,
        AppSecretHash = "not-a-secret",
        AppName = "Cancellation Test Application",
        IsActive = true,
        CreatedAt = DateTimeOffset.UtcNow
    };

    private sealed class TestDatabase : IAsyncDisposable
    {
        private readonly SqliteConnection _connection;
        private readonly DbContextOptions<IdentityDbContext> _options;

        private TestDatabase(
            SqliteConnection connection,
            DbContextOptions<IdentityDbContext> options,
            IdentityDbContext context)
        {
            _connection = connection;
            _options = options;
            Context = context;
        }

        public IdentityDbContext Context { get; }

        public IdentityDbContext CreateContext() => new(_options);

        public static async Task<TestDatabase> CreateAsync(IInterceptor? interceptor = null)
        {
            var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync(TestContext.Current.CancellationToken);
            var optionsBuilder = new DbContextOptionsBuilder<IdentityDbContext>()
                .UseSqlite(connection);
            if (interceptor != null)
            {
                optionsBuilder.AddInterceptors(interceptor);
            }

            var options = optionsBuilder.Options;
            var context = new IdentityDbContext(options);
            await context.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
            return new TestDatabase(connection, options, context);
        }

        public async ValueTask DisposeAsync()
        {
            await Context.DisposeAsync();
            await _connection.DisposeAsync();
        }
    }
}
