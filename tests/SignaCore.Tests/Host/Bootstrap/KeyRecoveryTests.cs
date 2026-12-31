using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Host.Bootstrap;
using SignaCore.Host.Configuration;
using SignaCore.Host.Startup;

namespace SignaCore.Tests.Host.Bootstrap;

public sealed class KeyRecoveryTests
{
    [Fact]
    public async Task RestorePreservesAccountsAndGrantsButReplacesCredentials()
    {
        using var fixture = new TemporaryDirectory();
        var database = new DatabaseOptions
        {
            Provider = "SQLite",
            ConnectionString = new SqliteConnectionStringBuilder
            {
                DataSource = Path.Combine(fixture.Path, "restore.db"), Pooling = false
            }.ToString()
        };
        await VerifyRecoveryAsync(database, fixture.Path);
    }

    internal static async Task VerifyRecoveryAsync(DatabaseOptions database, string root)
    {
        var ct = TestContext.Current.CancellationToken;
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var original = await InstallationTestSupport.PrepareCompletedInstallationAsync(
            Path.Combine(root, "old"), database, Guid.NewGuid().ToString("N"), "owner", password,
            new Dictionary<string, string> { [SystemSettingKeys.ConsulToken] = Guid.NewGuid().ToString("N") }, ct);
        var options = new DbContextOptionsBuilder<IdentityDbContext>();
        options.UseIdentityDatabase(database, enableRetryOnFailure: false);
        await using var db = new IdentityDbContext(options.Options);

        // Simulate a pre-upgrade settings aggregate, then start once with the old deployment.
        var previous = await db.Database.SqlQueryRaw<string>("SELECT values_json AS \"Value\" FROM service_settings").SingleAsync(ct);
        var settings = JsonSerializer.Deserialize<Dictionary<string, string>>(previous)!;
        settings.Remove(DelegationPolicy.Key);
        // Older aggregates can still hold retired keys when the deployment first imports delegation.
        settings[RetiredSettingKeys.LokiAllowInsecureHttp] = "false";
        settings[RetiredSettingKeys.SecurityAllowNonHttpsIssuer] = "true";
        settings[RetiredSettingKeys.HostedLoginHttpTestOrigins] = "[]";
        settings[RetiredSettingKeys.ConsulDiscoveryPreferIpAddress] = "true";
        var legacy = JsonSerializer.Serialize(settings);
        await db.Database.ExecuteSqlInterpolatedAsync($"UPDATE service_settings SET values_json = {legacy}", ct);
        var deployment = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Bootstrap:FilePath"] = original,
            ["Delegation:Enabled"] = "true",
            ["Delegation:Rules:0:Source"] = "portal",
            ["Delegation:Rules:0:Target"] = "resource",
            ["Delegation:Rules:0:Tenant"] = "org",
            ["Delegation:Rules:0:Role"] = "reader",
            ["Delegation:Rules:0:Scopes:0"] = "data.read",
            ["Delegation:Rules:0:RoleCallback"] = "https://resource.test/roles"
        }).Build();
        var environment = Mock.Of<IHostEnvironment>(e => e.EnvironmentName == Environments.Production);
        await InstallationStartup.RunAsync(BootstrapStore.Load(deployment, environment), deployment,
            environment, NullLoggerFactory.Instance, ct);
        File.Delete(original);
        var owner = await db.PasswordCredentials.AsNoTracking().SingleAsync(ct);
        var now = DateTimeOffset.UtcNow;
        var client = new AppRegistrationEntity
        {
            Id = Guid.NewGuid(), AppId = "sample", AppName = "Example", CreatedAt = now,
            AppSecretHash = BCrypt.Net.BCrypt.HashPassword(password, 4), AllowedScopes = "openid profile"
        };
        db.AppRegistrations.Add(client);
        db.AppRegistrations.Add(new AppRegistrationEntity
        {
            Id = Guid.NewGuid(), AppId = "browser", AppName = "Browser", CreatedAt = now,
            ClientType = OidcClientType.Public, AllowAuthorizationCode = true
        });
        var smsAccount = Guid.NewGuid();
        db.Accounts.Add(new AccountEntity { Id = smsAccount, IsActive = true, CreatedAt = now });
        db.Accounts.Add(new AccountEntity { Id = Guid.NewGuid(), IsActive = false, CreatedAt = now });
        var binding = new UserLoginEntity
        {
            Id = Guid.NewGuid(), AccountId = smsAccount, ProviderName = "sms", ProviderUserId = Guid.NewGuid().ToString("N")
        };
        db.UserLogins.Add(binding);
        db.AppSmsAccesses.Add(new AppSmsAccessEntity
        {
            Id = Guid.NewGuid(), AppRegistrationId = client.Id, UserLoginId = binding.Id, CreatedAt = now
        });
        var sessionId = Guid.NewGuid();
        db.IdentitySessions.Add(new IdentitySessionEntity
        {
            Id = sessionId, AccountId = owner.AccountId, PasswordCredentialId = owner.Id,
            AuthMethod = IdentityConstants.AuthMethodPassword, AuthTime = now, LastSeenAt = now,
            IdleExpiresAt = now.AddMinutes(15), AbsoluteExpiresAt = now.AddHours(1)
        });
        var family = Guid.NewGuid();
        db.RefreshTokens.Add(new RefreshTokenEntity
        {
            IdentitySessionId = sessionId, AuthTime = now, Scope = "openid offline_access",
            Id = family, FamilyId = family, AccountId = owner.AccountId, AppId = client.AppId,
            TokenValue = Guid.NewGuid().ToString("N"), CreatedAt = now, ExpiresAt = now.AddHours(1)
        });
        db.SecurityKeys.Add(new SecurityKeyEntity
        {
            Id = Guid.NewGuid(), KeyId = "retired", CreatedAt = now, ExpiresAt = now.AddDays(1),
            EncryptedPrivateKeyParams = "unavailable"
        });
        await db.SaveChangesAsync(ct);
        db.ChangeTracker.Clear();
        await db.Database.ExecuteSqlRawAsync(
            "INSERT INTO service_data_protection_keys (service_id,key_id,encrypted_xml) VALUES ('signacore','old','lost')", ct);
        var target = Directory.CreateDirectory(Path.Combine(root, "new")).FullName;
        var plan = await KeyRecoveryCommand.RecoverAsync(database, target, null);
        Assert.Empty(Directory.EnumerateFileSystemEntries(target));
        await Assert.ThrowsAsync<InvalidOperationException>(() => KeyRecoveryCommand.RecoverAsync(database, target, "wrong"));
        var collision = Path.Combine(target, "clients.json");
        await File.WriteAllTextAsync(collision, "do not overwrite", ct);
        await Assert.ThrowsAsync<IOException>(() => KeyRecoveryCommand.RecoverAsync(database, target, plan));
        Assert.Equal("do not overwrite", await File.ReadAllTextAsync(collision, ct));
        Assert.True(await db.SecurityKeys.AnyAsync(ct));
        Assert.False((await db.RefreshTokens.AsNoTracking().SingleAsync(ct)).IsRevoked);
        File.Delete(collision);

        await KeyRecoveryCommand.RecoverAsync(database, target, plan);
        await Assert.ThrowsAsync<InvalidOperationException>(() => KeyRecoveryCommand.RecoverAsync(database, target, plan));
        Assert.False(await db.SecurityKeys.AnyAsync(ct));
        Assert.True((await db.RefreshTokens.SingleAsync(ct)).IsRevoked);
        Assert.NotNull((await db.IdentitySessions.SingleAsync(ct)).RevokedAt);
        Assert.Equal(3, await db.Accounts.CountAsync(ct));
        Assert.Equal(1, await db.Accounts.CountAsync(a => !a.IsActive, ct));
        Assert.True(await db.AppSmsAccesses.AnyAsync(a => a.AppRegistrationId == client.Id && a.UserLoginId == binding.Id && a.IsActive, ct));
        Assert.Equal(smsAccount, (await db.UserLogins.SingleAsync(ct)).AccountId);
        var after = await db.PasswordCredentials.SingleAsync(ct);
        Assert.Equal(owner.AccountId, after.AccountId);
        Assert.True(BCrypt.Net.BCrypt.Verify(password, after.PasswordHash));
        Assert.Empty((await db.AppRegistrations.SingleAsync(x => x.AppId == "browser", ct)).AppSecretHash);
        var rotated = await db.AppRegistrations.SingleAsync(x => x.Id == client.Id, ct);
        Assert.Equal(client.AllowedScopes, rotated.AllowedScopes);
        Assert.False(BCrypt.Net.BCrypt.Verify(password, rotated.AppSecretHash));
        using var issued = JsonDocument.Parse(await File.ReadAllTextAsync(collision, ct));
        var secret = Assert.Single(issued.RootElement.EnumerateArray()).GetProperty("Secret").GetString();
        Assert.True(BCrypt.Net.BCrypt.Verify(secret, rotated.AppSecretHash));

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Bootstrap:FilePath"] = Path.Combine(target, "signacore.bootstrap.json")
        }).Build();
        var bootstrap = BootstrapStore.Load(configuration, environment);
        var startup = await InstallationStartup.RunAsync(bootstrap, configuration, environment, NullLoggerFactory.Instance, ct);
        Assert.NotNull(startup.SharedSnapshot);
        Assert.Null(startup.PlaintextSetupCode);
        Assert.True(string.IsNullOrEmpty(startup.ConfigurationEntries!.GetValueOrDefault(SystemSettingKeys.ConsulToken)));
        var restored = DelegationPolicy.Read(new ConfigurationBuilder()
            .AddInMemoryCollection(startup.ConfigurationEntries!).Build());
        Assert.True(restored.Enabled);
        var rule = Assert.Single(restored.Rules);
        Assert.Equal("portal", rule.Source);
        Assert.Equal("resource", rule.Target);
        Assert.Equal("org", rule.Tenant);
        Assert.Equal("reader", rule.Role);
        Assert.Equal("data.read", Assert.Single(rule.Scopes));
        Assert.Equal("https://resource.test/roles", rule.RoleCallback);
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        public string Path { get; } = Directory.CreateTempSubdirectory("signacore-restore-").FullName;
        public void Dispose()
        {
            SqliteConnection.ClearAllPools();
            Directory.Delete(Path, recursive: true);
        }
    }
}
