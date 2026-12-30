using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using ServiceMantle.Audit;
using ServiceMantle.Persistence.Relational.Stores;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using SignaCore.Database;
using SignaCore.Domain.Services.Ldap;
using SignaCore.Domain.Services.Sms;
using SignaCore.Domain.Services;
using SignaCore.Domain.Validators;
using SignaCore.Domain;
using SignaCore.Host.Controllers;
using SignaCore.Host.Http;
using SignaCore.Host.Management;
using SignaCore.Host.Models;
using SignaCore.Host.Services;
using SignaCore.Host;
using SignaCore.Tests.TestSupport;
using System.Data.Common;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace SignaCore.Tests.Host.Controllers;

public sealed class AuditTransactionTests
{
    [Fact]
    public async Task CreateApp_WhenAuditInsertFails_RollsBackApplicationAndReturnsFailure()
    {
        await using var database = await SqliteTestDatabase.CreateAsync();
        await database.Context.Database.ExecuteSqlRawAsync(
            """
            CREATE TRIGGER fail_audit_insert
            BEFORE INSERT ON service_audit_logs
            BEGIN
                SELECT RAISE(ABORT, 'audit insert failed');
            END;
            """,
            TestContext.Current.CancellationToken);

        var controller = CreateAdminController();

        await Assert.ThrowsAsync<DbUpdateException>(() => controller.CreateApp(
            new AdminCreateAppRequest("Atomic app", null, 0),
            new AppRegistrationRepository(database.Context),
            new CallbackUrlValidator(),
            new EfCoreUnitOfWork(database.Context),
            CreateAuditWriter(database.Context),
            TestContext.Current.CancellationToken));

        database.Context.ChangeTracker.Clear();
        Assert.False(await database.Context.AppRegistrations.AnyAsync(TestContext.Current.CancellationToken));
        Assert.False(await SharedAuditTable.AnyAsync(database.Context, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task CreateApp_WhenBusinessInsertFails_RollsBackAuditAndReturnsFailure()
    {
        await using var database = await SqliteTestDatabase.CreateAsync();
        await database.Context.Database.ExecuteSqlRawAsync(
            """
            CREATE TRIGGER fail_application_insert
            BEFORE INSERT ON app_registrations
            BEGIN
                SELECT RAISE(ABORT, 'application insert failed');
            END;
            """,
            TestContext.Current.CancellationToken);

        var controller = CreateAdminController();

        await Assert.ThrowsAsync<DbUpdateException>(() => controller.CreateApp(
            new AdminCreateAppRequest("Atomic app", null, 0),
            new AppRegistrationRepository(database.Context),
            new CallbackUrlValidator(),
            new EfCoreUnitOfWork(database.Context),
            CreateAuditWriter(database.Context),
            TestContext.Current.CancellationToken));

        database.Context.ChangeTracker.Clear();
        Assert.False(await database.Context.AppRegistrations.AnyAsync(TestContext.Current.CancellationToken));
        Assert.False(await SharedAuditTable.AnyAsync(database.Context, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AdminPasswordFailure_WhenLoginHistoryInsertFails_RollsBackAttemptIncrease()
    {
        await using var database = await SqliteTestDatabase.CreateAsync();
        var passwordHasher = CreatePasswordHasher();
        var account = CreateAccount();
        database.Context.Accounts.Add(account);
        database.Context.PasswordCredentials.Add(CreatePasswordCredential(
            account.Id,
            "admin",
            passwordHasher.HashPassword("correct-value")));
        database.Context.LoginAttempts.Add(CreateLoginAttempt("admin"));
        await database.Context.SaveChangesAsync(TestContext.Current.CancellationToken);
        await FailLoginHistoryInsertAsync(database.Context);
        var loginAttemptRepository = new LoginAttemptRepository(database.Context);
        var validator = new PasswordValidator(
            new PasswordCredentialRepository(database.Context),
            new AccountRepository(database.Context),
            loginAttemptRepository,
            passwordHasher,
            new PasswordDecoyHash(new PasswordHasherOptions { WorkFactor = 4 }),
            NullLogger<PasswordValidator>.Instance);

        // The shared management login adapter runs the same recorder the legacy admin login ran,
        // so the transactional rollback of the failed-login path keeps its proof through the
        // identity provider.
        var credentials = new CredentialAccessor();
        credentials.Set("admin", "wrong-value");
        var provider = new IdentityProvider(
            credentials,
            new ValidatorFactory([validator], NullLogger<ValidatorFactory>.Instance),
            new AdminIdentityOptions { Username = "admin" },
            new AdminLoginStateRecorder(
                loginAttemptRepository,
                CreateAuditService(database.Context),
                new EfCoreUnitOfWork(database.Context),
                database.Context,
                NullLogger<AdminLoginStateRecorder>.Instance),
            new HttpContextAccessor { HttpContext = new DefaultHttpContext() },
            NullLogger<IdentityProvider>.Instance);

        await Assert.ThrowsAsync<DbUpdateException>(() =>
            provider.GetIdentityAsync(TestContext.Current.CancellationToken).AsTask());

        database.Context.ChangeTracker.Clear();
        Assert.Equal(1, (await database.Context.LoginAttempts
            .AsNoTracking()
            .SingleAsync(TestContext.Current.CancellationToken)).FailedAttempts);
        Assert.Empty(await database.Context.LoginHistories
            .AsNoTracking()
            .ToListAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task RemoveExchangeTrust_WhenConcurrentDeleteLoses_ReturnsNotFoundWithoutAudit()
    {
        await using var database = await SharedSqliteTestDatabase.CreateAsync();
        var acceptingApp = CreateApp("accepting-app");
        var sourceApp = CreateApp("source-app");
        await using (var seedContext = database.CreateContext())
        {
            seedContext.AppRegistrations.AddRange(acceptingApp, sourceApp);
            seedContext.AppExchangeTrusts.Add(new AppExchangeTrustEntity
            {
                Id = Guid.NewGuid(),
                AppRegistrationId = acceptingApp.Id,
                SourceAppRegistrationId = sourceApp.Id,
                CreatedAt = DateTimeOffset.UtcNow
            });
            await seedContext.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        await using var firstContext = database.CreateContext();
        await using var secondContext = database.CreateContext();
        var bothDeletesStaged = new AsyncBarrier(participantCount: 2);
        var firstSaveCompleted = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var firstTask = CreateAdminController().RemoveExchangeTrust(
            acceptingApp.AppId,
            sourceApp.AppId,
            new AppRegistrationRepository(firstContext),
            new CoordinatedExchangeTrustRepository(firstContext, bothDeletesStaged),
            CreateAuditWriter(firstContext),
            new OrderedUnitOfWork(firstContext, Task.CompletedTask, firstSaveCompleted),
            firstContext,
            TestContext.Current.CancellationToken);
        var secondTask = CreateAdminController().RemoveExchangeTrust(
            acceptingApp.AppId,
            sourceApp.AppId,
            new AppRegistrationRepository(secondContext),
            new CoordinatedExchangeTrustRepository(secondContext, bothDeletesStaged),
            CreateAuditWriter(secondContext),
            new OrderedUnitOfWork(secondContext, firstSaveCompleted.Task),
            secondContext,
            TestContext.Current.CancellationToken);

        var results = await Task.WhenAll(firstTask, secondTask);

        Assert.IsType<OkObjectResult>(results[0]);
        Assert.IsType<NotFoundObjectResult>(results[1]);
        Assert.Empty(secondContext.ChangeTracker.Entries());

        await using var verificationContext = database.CreateContext();
        Assert.False(await verificationContext.AppExchangeTrusts
            .AnyAsync(TestContext.Current.CancellationToken));
        var audit = Assert.Single(await SharedAuditTable.ReadAsync(
            verificationContext, TestContext.Current.CancellationToken));
        Assert.Equal("app_exchange_trust_removed", audit.Action);
        Assert.Equal(acceptingApp.AppId, audit.TargetId);
        Assert.Contains(sourceApp.AppId, audit.SecurityDescription, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RevokeSmsUser_WhenCleanupDeletesTokenBeforeTheUpdate_StillRevokesAndAudits()
    {
        // CleanupWorker.RemoveExpiredAndRevokedAsync deletes expired-but-unrevoked rows, which the
        // revocation query also matches. Drop one such row just before the revoking UPDATE runs.
        var interceptor = new DeleteRowBeforeRefreshTokenUpdateInterceptor("sms-expired");
        await using var database = await SqliteTestDatabase.CreateAsync(interceptor);
        var targets = await SeedRevocationTargetsAsync(database.Context);

        var auditService = CreateTokenAssertingAuditWriter(database.Context);
        var result = await CreateAdminController().RevokeSmsUser(
            targets.App.AppId,
            targets.UserLoginId,
            database.Context,
            auditService,
            TestContext.Current.CancellationToken);

        Assert.IsType<OkObjectResult>(result);
        Assert.Equal(1, auditService.ActionCalls);
        Assert.True(interceptor.Fired);

        database.Context.ChangeTracker.Clear();
        Assert.False(await database.Context.AppSmsAccesses
            .Select(access => access.IsActive)
            .SingleAsync(TestContext.Current.CancellationToken));
        Assert.False(await database.Context.RefreshTokens
            .AnyAsync(token => token.Id == targets.ExpiredSmsTokenId, TestContext.Current.CancellationToken));
        Assert.True(await database.Context.RefreshTokens
            .Where(token => token.Id == targets.ActiveSmsTokenId)
            .Select(token => token.IsRevoked)
            .SingleAsync(TestContext.Current.CancellationToken));
        var audit = Assert.Single(await SharedAuditTable.ReadAsync(
            database.Context, TestContext.Current.CancellationToken));
        Assert.Equal("app_sms_user_revoked", audit.Action);
        Assert.Equal(targets.App.AppId, audit.TargetId);
    }

    [Fact]
    public async Task RevokeSmsUser_WhenAuditInsertFails_RollsBackAccessAndTokenRevocation()
    {
        await using var database = await SqliteTestDatabase.CreateAsync();
        var targets = await SeedRevocationTargetsAsync(database.Context);
        await FailAuditLogInsertAsync(database.Context);

        var audit = CreateTokenAssertingAuditWriter(database.Context);
        await Assert.ThrowsAsync<DbUpdateException>(() => CreateAdminController().RevokeSmsUser(
            targets.App.AppId,
            targets.UserLoginId,
            database.Context,
            audit,
            TestContext.Current.CancellationToken));

        Assert.Equal(1, audit.ActionCalls);

        await AssertRevocationRolledBackAsync(database.Context, targets.ActiveSmsTokenId);
        Assert.True(await database.Context.AppSmsAccesses
            .Select(access => access.IsActive)
            .SingleAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task RevokeWechatUser_WhenAuditInsertFails_RollsBackAccessAndTokenRevocation()
    {
        await using var database = await SqliteTestDatabase.CreateAsync();
        var targets = await SeedRevocationTargetsAsync(database.Context);
        await FailAuditLogInsertAsync(database.Context);

        var audit = CreateTokenAssertingAuditWriter(database.Context);
        await Assert.ThrowsAsync<DbUpdateException>(() => CreateAdminController().RevokeWechatUser(
            targets.App.AppId,
            targets.UserLoginId,
            database.Context,
            audit,
            TestContext.Current.CancellationToken));

        Assert.Equal(1, audit.ActionCalls);

        await AssertRevocationRolledBackAsync(database.Context, targets.ActiveWechatTokenId);
        Assert.True(await database.Context.AppWechatAccesses
            .Select(access => access.IsActive)
            .SingleAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task RevokeLdapUser_WhenAuditInsertFails_RollsBackAccessAndTokenRevocation()
    {
        await using var database = await SqliteTestDatabase.CreateAsync();
        var targets = await SeedRevocationTargetsAsync(database.Context);
        await FailAuditLogInsertAsync(database.Context);

        var audit = CreateTokenAssertingAuditWriter(database.Context);
        await Assert.ThrowsAsync<DbUpdateException>(() => CreateAdminController().RevokeLdapUser(
            targets.App.AppId,
            targets.LdapCredentialId,
            database.Context,
            audit,
            TestContext.Current.CancellationToken));

        Assert.Equal(1, audit.ActionCalls);

        await AssertRevocationRolledBackAsync(database.Context, targets.ActiveLdapTokenId);
        Assert.True(await database.Context.AppLdapAccesses
            .Select(access => access.IsActive)
            .SingleAsync(TestContext.Current.CancellationToken));
    }


    public static TheoryData<string> AppAccessRevocationProviders() => new("sms", "wechat", "ldap");

    /// <summary>
    /// The revocation helper runs its transaction through the EF execution strategy, so the retry
    /// loop, every statement inside the delegate and the staged audit write have to observe the
    /// request token instead of the default one.
    /// </summary>
    [Theory]
    [MemberData(nameof(AppAccessRevocationProviders))]
    public async Task RevokeAppAccess_PassesTheRequestTokenToTheExecutionStrategyAndTheAudit(string provider)
    {
        using var cancellation = new CancellationTokenSource();
        var observedTokens = new List<CancellationToken>();
        await using var database = await SqliteTestDatabase.CreateAsync(
            configureProvider: options => options.ExecutionStrategy(
                dependencies => new RecordingExecutionStrategy(dependencies, observedTokens)));
        var targets = await SeedRevocationTargetsAsync(database.Context);
        var audit = CreateTokenAssertingAuditWriter(database.Context, cancellation.Token);
        observedTokens.Clear();

        var result = await InvokeRevocationAsync(
            provider, database.Context, audit, targets, cancellation.Token);

        Assert.IsType<OkObjectResult>(result);
        Assert.Equal(1, audit.ActionCalls);
        Assert.NotEmpty(observedTokens);
        Assert.All(observedTokens, token => Assert.Equal(cancellation.Token, token));
        database.Context.ChangeTracker.Clear();
        var audited = Assert.Single(await SharedAuditTable.ReadAsync(
            database.Context, TestContext.Current.CancellationToken));
        Assert.Equal($"app_{provider}_user_revoked", audited.Action);
    }

    /// <summary>
    /// A retry decision taken after the caller gave up must end the request. With the execution
    /// strategy overload that takes no token, the loop would replay the whole revoking transaction
    /// once the request was already canceled.
    /// </summary>
    [Fact]
    public async Task RevokeAppAccess_WhenCanceledBeforeARetry_StopsInsteadOfReplayingTheTransaction()
    {
        using var cancellation = new CancellationTokenSource();
        var interceptor = new CancelAndFailFirstCommitInterceptor(cancellation);
        await using var database = await SqliteTestDatabase.CreateAsync(
            interceptor,
            options => options.ExecutionStrategy(
                dependencies => new RetryOnRevocationFailureExecutionStrategy(dependencies)));
        var targets = await SeedRevocationTargetsAsync(database.Context);
        interceptor.Armed = true;

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            CreateAdminController().RevokeSmsUser(
                targets.App.AppId,
                targets.UserLoginId,
                database.Context,
                CreateTokenAssertingAuditWriter(database.Context, cancellation.Token),
                cancellation.Token));

        Assert.Equal(cancellation.Token, exception.CancellationToken);
        Assert.Equal(1, interceptor.CommitAttempts);
        Assert.Equal(1, interceptor.TransactionsStarted);
        database.Context.ChangeTracker.Clear();
        Assert.True(await database.Context.AppSmsAccesses
            .Select(access => access.IsActive)
            .SingleAsync(TestContext.Current.CancellationToken));
        await AssertRevocationRolledBackAsync(database.Context, targets.ActiveSmsTokenId);
    }

    private static Task<IActionResult> InvokeRevocationAsync(
        string provider,
        IdentityDbContext context,
        IManagementAuditWriter auditWriter,
        RevocationTargets targets,
        CancellationToken cancellationToken) => provider switch
        {
            "sms" => CreateAdminController().RevokeSmsUser(
                targets.App.AppId, targets.UserLoginId, context, auditWriter, cancellationToken),
            "wechat" => CreateAdminController().RevokeWechatUser(
                targets.App.AppId, targets.UserLoginId, context, auditWriter, cancellationToken),
            "ldap" => CreateAdminController().RevokeLdapUser(
                targets.App.AppId, targets.LdapCredentialId, context, auditWriter, cancellationToken),
            _ => throw new ArgumentOutOfRangeException(nameof(provider), provider, "Unknown revocation provider.")
        };

    private static TokenAssertingAuditWriter CreateTokenAssertingAuditWriter(
        IdentityDbContext context, CancellationToken? expectedToken = null) =>
        new(CreateAuditWriter(context), expectedToken ?? TestContext.Current.CancellationToken);

    private static async Task AssertRevocationRolledBackAsync(IdentityDbContext context, Guid tokenId)
    {
        context.ChangeTracker.Clear();
        Assert.False(await context.RefreshTokens
            .Where(token => token.Id == tokenId)
            .Select(token => token.IsRevoked)
            .SingleAsync(TestContext.Current.CancellationToken));
        Assert.False(await SharedAuditTable.AnyAsync(context, TestContext.Current.CancellationToken));
    }

    private static Task FailAuditLogInsertAsync(IdentityDbContext context) =>
        context.Database.ExecuteSqlRawAsync(
            """
            CREATE TRIGGER fail_audit_insert
            BEFORE INSERT ON service_audit_logs
            BEGIN
                SELECT RAISE(ABORT, 'audit insert failed');
            END;
            """,
            TestContext.Current.CancellationToken);

    private static async Task<RevocationTargets> SeedRevocationTargetsAsync(IdentityDbContext context)
    {
        var account = CreateAccount();
        var app = CreateApp("revoke-app");
        var userLogin = new UserLoginEntity
        {
            Id = Guid.NewGuid(),
            AccountId = account.Id,
            ProviderName = "Sms",
            ProviderNameNormalized = "sms",
            ProviderUserId = "+8613800000000"
        };
        var ldapCredential = new LdapCredentialEntity
        {
            Id = Guid.NewGuid(),
            AccountId = account.Id,
            DirectoryKey = "corp",
            DirectoryKeyNormalized = "corp",
            ObjectGuid = Guid.NewGuid(),
            UserPrincipalName = "member@corp.example",
            UserPrincipalNameNormalized = "member@corp.example",
            SamAccountName = "member",
            SamAccountNameNormalized = "member",
            CreatedAt = DateTimeOffset.UtcNow
        };
        var now = DateTimeOffset.UtcNow;
        var activeSmsToken = CreateRefreshToken(account.Id, app.AppId, "sms-active", now.AddHours(1));
        activeSmsToken.SmsUserLoginId = userLogin.Id;
        var expiredSmsToken = CreateRefreshToken(account.Id, app.AppId, "sms-expired", now.AddHours(-1));
        expiredSmsToken.SmsUserLoginId = userLogin.Id;
        var activeWechatToken = CreateRefreshToken(account.Id, app.AppId, "wechat-active", now.AddHours(1));
        activeWechatToken.WechatUserLoginId = userLogin.Id;
        var activeLdapToken = CreateRefreshToken(account.Id, app.AppId, "ldap-active", now.AddHours(1));
        activeLdapToken.LdapCredentialId = ldapCredential.Id;

        context.Accounts.Add(account);
        context.AppRegistrations.Add(app);
        context.UserLogins.Add(userLogin);
        context.LdapCredentials.Add(ldapCredential);
        context.AppSmsAccesses.Add(new AppSmsAccessEntity
        {
            Id = Guid.NewGuid(),
            AppRegistrationId = app.Id,
            UserLoginId = userLogin.Id,
            ApprovalSource = SmsAccessApprovalSource.Admin,
            IsActive = true,
            CreatedAt = now
        });
        context.AppWechatAccesses.Add(new AppWechatAccessEntity
        {
            Id = Guid.NewGuid(),
            AppRegistrationId = app.Id,
            UserLoginId = userLogin.Id,
            ApprovalSource = WechatAccessApprovalSource.SelfBind,
            IsActive = true,
            CreatedAt = now
        });
        context.AppLdapAccesses.Add(new AppLdapAccessEntity
        {
            Id = Guid.NewGuid(),
            AppRegistrationId = app.Id,
            LdapCredentialId = ldapCredential.Id,
            ApprovalSource = LdapAccessApprovalSource.Admin,
            IsActive = true,
            CreatedAt = now
        });
        context.RefreshTokens.AddRange(
            activeSmsToken, expiredSmsToken, activeWechatToken, activeLdapToken);
        await context.SaveChangesAsync(TestContext.Current.CancellationToken);
        context.ChangeTracker.Clear();

        return new RevocationTargets(
            app,
            userLogin.Id,
            ldapCredential.Id,
            activeSmsToken.Id,
            expiredSmsToken.Id,
            activeWechatToken.Id,
            activeLdapToken.Id);
    }

    private static RefreshTokenEntity CreateRefreshToken(
        Guid accountId, string appId, string tokenValue, DateTimeOffset expiresAt)
    {
        var id = Guid.NewGuid();
        return new RefreshTokenEntity
        {
            Id = id,
            // PS-07: a directly seeded legacy row is the singleton root of its own family.
            FamilyId = id,
            AccountId = accountId,
            AppId = appId,
            TokenValue = tokenValue,
            ExpiresAt = expiresAt,
            CreatedAt = DateTimeOffset.UtcNow,
            IsRevoked = false
        };
    }

    /// <summary>
    /// Fails the test when an audit write observes anything other than the token the caller passed
    /// in, so a revocation path falling back to the default token cannot pass unnoticed.
    /// </summary>
    private sealed class TokenAssertingAuditWriter(
        IManagementAuditWriter inner, CancellationToken expectedToken) : IManagementAuditWriter
    {
        public int ActionCalls { get; private set; }

        public ValueTask<ManagementAuditRecord> RecordAsync(
            ManagementAuditEvent auditEvent,
            CancellationToken cancellationToken = default)
        {
            Assert.Equal(expectedToken, cancellationToken);
            ActionCalls++;
            return inner.RecordAsync(auditEvent, cancellationToken);
        }
    }

    /// <summary>Records the token every execution-strategy run observes, retrying nothing.</summary>
    private sealed class RecordingExecutionStrategy(
        ExecutionStrategyDependencies dependencies, List<CancellationToken> observedTokens)
        : ExecutionStrategy(dependencies, 3, TimeSpan.FromMilliseconds(1))
    {
        public override Task<TResult> ExecuteAsync<TState, TResult>(
            TState state,
            Func<DbContext, TState, CancellationToken, Task<TResult>> operation,
            Func<DbContext, TState, CancellationToken, Task<ExecutionResult<TResult>>>? verifySucceeded,
            CancellationToken cancellationToken = default)
        {
            observedTokens.Add(cancellationToken);
            return base.ExecuteAsync(state, operation, verifySucceeded, cancellationToken);
        }

        protected override bool ShouldRetryOn(Exception exception) => false;
    }

    private sealed class RetryOnRevocationFailureExecutionStrategy(ExecutionStrategyDependencies dependencies)
        : ExecutionStrategy(dependencies, 3, TimeSpan.FromMilliseconds(1))
    {
        protected override bool ShouldRetryOn(Exception exception) => exception is TransientRevocationException;
    }

    private sealed class TransientRevocationException : Exception;

    /// <summary>
    /// Cancels the request and fails the first commit transiently, so the execution strategy reaches
    /// its retry decision with cancellation already requested.
    /// </summary>
    private sealed class CancelAndFailFirstCommitInterceptor(CancellationTokenSource cancellation)
        : DbTransactionInterceptor
    {
        // Schema creation and seeding commit on this connection too; only the request under test
        // may be observed.
        public bool Armed { get; set; }

        public int CommitAttempts { get; private set; }

        public int TransactionsStarted { get; private set; }

        public override ValueTask<InterceptionResult<DbTransaction>> TransactionStartingAsync(
            DbConnection connection,
            TransactionStartingEventData eventData,
            InterceptionResult<DbTransaction> result,
            CancellationToken cancellationToken = default)
        {
            if (Armed)
            {
                Assert.Equal(cancellation.Token, cancellationToken);
                TransactionsStarted++;
            }

            return ValueTask.FromResult(result);
        }

        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default)
        {
            if (!Armed) return ValueTask.FromResult(result);
            Assert.Equal(cancellation.Token, cancellationToken);
            CommitAttempts++;
            if (CommitAttempts > 1) return ValueTask.FromResult(result);
            cancellation.Cancel();
            throw new TransientRevocationException();
        }
    }

    private sealed record RevocationTargets(
        AppRegistrationEntity App,
        Guid UserLoginId,
        Guid LdapCredentialId,
        Guid ActiveSmsTokenId,
        Guid ExpiredSmsTokenId,
        Guid ActiveWechatTokenId,
        Guid ActiveLdapTokenId);

    /// <summary>
    /// Deletes one refresh token on the same connection immediately before the statement that
    /// revokes refresh tokens, reproducing a cleanup pass that removes a matched row after the
    /// request started. A tracked per-row update would report zero affected rows here and throw
    /// <see cref="DbUpdateConcurrencyException"/>.
    /// </summary>
    private sealed class DeleteRowBeforeRefreshTokenUpdateInterceptor : DbCommandInterceptor
    {
        private readonly string _tokenValue;
        private int _fired;

        public DeleteRowBeforeRefreshTokenUpdateInterceptor(string tokenValue) => _tokenValue = tokenValue;

        public bool Fired => Volatile.Read(ref _fired) == 1;

        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            DeleteIfRevokingRefreshTokens(command);
            return base.NonQueryExecutingAsync(command, eventData, result, cancellationToken);
        }

        // A tracked per-row update is sent as "UPDATE ... RETURNING 1", which executes as a reader
        // rather than a non-query, so both paths have to be covered for the seam to hold whichever
        // shape the endpoint uses.
        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default)
        {
            DeleteIfRevokingRefreshTokens(command);
            return base.ReaderExecutingAsync(command, eventData, result, cancellationToken);
        }

        private void DeleteIfRevokingRefreshTokens(DbCommand command)
        {
            if (!command.CommandText.Contains("refresh_tokens", StringComparison.Ordinal) ||
                !command.CommandText.TrimStart().StartsWith("UPDATE", StringComparison.OrdinalIgnoreCase) ||
                Interlocked.Exchange(ref _fired, 1) != 0)
            {
                return;
            }

            using var delete = command.Connection!.CreateCommand();
            delete.Transaction = command.Transaction;
            delete.CommandText = "DELETE FROM refresh_tokens WHERE token_value = $token";
            var parameter = delete.CreateParameter();
            parameter.ParameterName = "$token";
            parameter.Value = _tokenValue;
            delete.Parameters.Add(parameter);
            delete.ExecuteNonQuery();
        }
    }

    private static AdminController CreateAdminController()
    {
        var controller = AuthTestDoubles.CreateAdminController();
        controller.HttpContext.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.20");
        return controller;
    }

    private static AuditService CreateAuditService(IdentityDbContext context) =>
        new(new LoginHistoryRepository(context));

    private static EfCoreManagementAuditWriter<IdentityDbContext> CreateAuditWriter(
        IdentityDbContext context) => new(context);

    private static IPasswordHasher CreatePasswordHasher() =>
        new BCryptPasswordHasher(new PasswordHasherOptions { WorkFactor = 4 });

    private static AccountEntity CreateAccount() => new()
    {
        Id = Guid.NewGuid(),
        IsActive = true,
        CreatedAt = DateTimeOffset.UtcNow
    };

    private static PasswordCredentialEntity CreatePasswordCredential(
        Guid accountId,
        string username,
        string passwordHash) => new()
        {
            Id = Guid.NewGuid(),
            AccountId = accountId,
            Username = username,
            PasswordHash = passwordHash,
            CreatedAt = DateTimeOffset.UtcNow
        };

    private static LoginAttemptEntity CreateLoginAttempt(string username) => new()
    {
        Id = Guid.NewGuid(),
        Username = username,
        FailedAttempts = 1,
        LastAttemptAt = DateTimeOffset.UtcNow
    };

    private static Task FailLoginHistoryInsertAsync(IdentityDbContext context) =>
        context.Database.ExecuteSqlRawAsync(
            """
            CREATE TRIGGER fail_login_history_insert
            BEFORE INSERT ON login_histories
            BEGIN
                SELECT RAISE(ABORT, 'login history insert failed');
            END;
            """,
            TestContext.Current.CancellationToken);

    private static AppRegistrationEntity CreateApp(string appId) => new()
    {
        Id = Guid.NewGuid(),
        AppId = appId,
        AppIdNormalized = IdentityValueNormalizer.Normalize(appId),
        AppName = appId,
        AppSecretHash = "not-used",
        IsActive = true,
        CreatedAt = DateTimeOffset.UtcNow
    };

    private sealed class AsyncBarrier
    {
        private readonly TaskCompletionSource _released = new(
            TaskCreationOptions.RunContinuationsAsynchronously);
        private int _remaining;

        public AsyncBarrier(int participantCount) => _remaining = participantCount;

        public async Task SignalAndWaitAsync(CancellationToken cancellationToken)
        {
            if (Interlocked.Decrement(ref _remaining) == 0)
            {
                _released.TrySetResult();
            }

            await _released.Task.WaitAsync(cancellationToken);
        }
    }

    private sealed class CoordinatedExchangeTrustRepository : IAppExchangeTrustRepository
    {
        private readonly AppExchangeTrustRepository _inner;
        private readonly AsyncBarrier _barrier;

        public CoordinatedExchangeTrustRepository(IdentityDbContext context, AsyncBarrier barrier)
        {
            _inner = new AppExchangeTrustRepository(context);
            _barrier = barrier;
        }

        public Task<bool> IsTrustedSourceAsync(
            Guid appRegistrationId,
            string sourceAppId,
            CancellationToken cancellationToken = default) =>
            _inner.IsTrustedSourceAsync(appRegistrationId, sourceAppId, cancellationToken);

        public Task<IReadOnlyList<AppExchangeTrust>> ListSourcesAsync(
            Guid appRegistrationId,
            CancellationToken cancellationToken = default) =>
            _inner.ListSourcesAsync(appRegistrationId, cancellationToken);

        public Task<AppExchangeTrust> AddAsync(
            AppRegistrationEntity app,
            AppRegistrationEntity sourceApp,
            Guid? approvedBy,
            CancellationToken cancellationToken = default) =>
            _inner.AddAsync(app, sourceApp, approvedBy, cancellationToken);

        public async Task<bool> RemoveAsync(
            Guid appRegistrationId,
            Guid sourceAppRegistrationId,
            CancellationToken cancellationToken = default)
        {
            var removed = await _inner.RemoveAsync(
                appRegistrationId,
                sourceAppRegistrationId,
                cancellationToken);
            await _barrier.SignalAndWaitAsync(cancellationToken);
            return removed;
        }
    }

    private sealed class OrderedUnitOfWork : IUnitOfWork
    {
        private readonly IdentityDbContext _context;
        private readonly Task _waitBeforeSave;
        private readonly TaskCompletionSource? _saveCompleted;

        public OrderedUnitOfWork(
            IdentityDbContext context,
            Task waitBeforeSave,
            TaskCompletionSource? saveCompleted = null)
        {
            _context = context;
            _waitBeforeSave = waitBeforeSave;
            _saveCompleted = saveCompleted;
        }

        public async Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
        {
            await _waitBeforeSave.WaitAsync(cancellationToken);
            try
            {
                return await _context.SaveChangesAsync(cancellationToken);
            }
            finally
            {
                _saveCompleted?.TrySetResult();
            }
        }
    }

    private sealed class SqliteTestDatabase : IAsyncDisposable
    {
        private SqliteTestDatabase(SqliteConnection connection, IdentityDbContext context)
        {
            Connection = connection;
            Context = context;
        }

        private SqliteConnection Connection { get; }

        public IdentityDbContext Context { get; }

        public static async Task<SqliteTestDatabase> CreateAsync(
            IInterceptor? interceptor = null,
            Action<SqliteDbContextOptionsBuilder>? configureProvider = null)
        {
            var connection = new SqliteConnection("Data Source=:memory:");
            await connection.OpenAsync(TestContext.Current.CancellationToken);
            var builder = new DbContextOptionsBuilder<IdentityDbContext>()
                .UseSqlite(connection, provider => configureProvider?.Invoke(provider));
            if (interceptor != null) builder.AddInterceptors(interceptor);
            var context = new IdentityDbContext(builder.Options);
            await context.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
            return new SqliteTestDatabase(connection, context);
        }

        public async ValueTask DisposeAsync()
        {
            await Context.DisposeAsync();
            await Connection.DisposeAsync();
        }
    }

    private sealed class SharedSqliteTestDatabase : IAsyncDisposable
    {
        private readonly string _connectionString;
        private readonly SqliteConnection _keepAliveConnection;

        private SharedSqliteTestDatabase(string connectionString, SqliteConnection keepAliveConnection)
        {
            _connectionString = connectionString;
            _keepAliveConnection = keepAliveConnection;
        }

        public static async Task<SharedSqliteTestDatabase> CreateAsync()
        {
            var connectionString = $"Data Source=audit-{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
            var keepAliveConnection = new SqliteConnection(connectionString);
            await keepAliveConnection.OpenAsync(TestContext.Current.CancellationToken);
            var database = new SharedSqliteTestDatabase(connectionString, keepAliveConnection);
            await using var context = database.CreateContext();
            await context.Database.EnsureCreatedAsync(TestContext.Current.CancellationToken);
            return database;
        }

        public IdentityDbContext CreateContext() => new(
            new DbContextOptionsBuilder<IdentityDbContext>()
                .UseSqlite(_connectionString)
                .Options);

        public async ValueTask DisposeAsync() => await _keepAliveConnection.DisposeAsync();
    }
}
