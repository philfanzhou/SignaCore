using System.Data;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ServiceMantle.Audit;
using ServiceMantle.Bootstrap;
using ServiceMantle.Installation;
using ServiceMantle.Persistence.Relational.Stores;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Host.Bootstrap;
using SignaCore.Host.Configuration;
using SignaCore.Host.Installation;

namespace SignaCore.Host.Startup;

internal static class KeyRecoveryCommand
{
    private const string Command = "--recover-keys";

    public static async Task<int> RunAsync(string[] args)
    {
        if (args is not [Command] and not [Command, "--apply", _])
        {
            Console.Error.WriteLine("Usage: --recover-keys [--apply PLAN]");
            return 2;
        }

        try
        {
            var connection = Environment.GetEnvironmentVariable("SIGNACORE_RECOVERY_CONNECTION");
            var directory = Environment.GetEnvironmentVariable("SIGNACORE_RECOVERY_DIRECTORY");
            if (string.IsNullOrWhiteSpace(connection) || string.IsNullOrWhiteSpace(directory)
                || !Path.IsPathFullyQualified(directory) || !Directory.Exists(directory)
                || Directory.EnumerateFileSystemEntries(directory).Any()
                || new DirectoryInfo(directory).LinkTarget != null
                || (!OperatingSystem.IsWindows() && File.GetUnixFileMode(directory) !=
                    (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute)))
            {
                Console.Error.WriteLine("Supply a dedicated recovery connection and an empty private output directory.");
                return 2;
            }

            var confirmation = args.Length == 3 ? args[2] : null;
            var database = new DatabaseOptions
            {
                ConnectionString = connection,
                Provider = Environment.GetEnvironmentVariable("SIGNACORE_RECOVERY_PROVIDER") ?? "PostgreSQL",
                ServerVersion = Environment.GetEnvironmentVariable("SIGNACORE_RECOVERY_SERVER_VERSION")
            };
            var plan = await RecoverAsync(database, directory, confirmation);
            Console.WriteLine(confirmation is null
                ? $"Preview only. Review the restored target before using {Command} --apply {plan}"
                : "Recovery committed. Secure the newly generated credentials and verify the isolated deployment.");
            return 0;
        }
        catch (Exception)
        {
            // Database, driver and file exceptions can include secrets. Never retry an ambiguous commit.
            Console.Error.WriteLine("Recovery stopped. Check the isolated restore, schema, permissions and plan. " +
                "Keep the output private. After an uncertain commit use a fresh restore and empty directory.");
            return 1;
        }
    }

    private static void WriteCredentials(string path, object credentials)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var stream = new FileStream(path, options);
        JsonSerializer.Serialize(stream, credentials);
        stream.Flush(flushToDisk: true);
    }

    internal static async Task<string> RecoverAsync(DatabaseOptions database, string directory, string? confirmation)
    {
        database.Validate();
        if (database.ProviderKind == DatabaseProvider.Sqlite)
        {
            var sqlite = new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder(database.ConnectionString);
            if (!Path.IsPathFullyQualified(sqlite.DataSource) || !File.Exists(sqlite.DataSource))
                throw new InvalidOperationException();
        }

        var options = new DbContextOptionsBuilder<IdentityDbContext>();
        options.UseIdentityDatabase(database, enableRetryOnFailure: false);
        await using var db = new IdentityDbContext(options.Options);
        await using var tx = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        if (confirmation is not null && db.Database.IsNpgsql())
        {
            await db.Database.ExecuteSqlRawAsync(
                "LOCK TABLE service_settings, security_keys, service_data_protection_keys, app_registrations IN ACCESS EXCLUSIVE MODE NOWAIT");
        }
        if (!db.Database.GetMigrations().Order().SequenceEqual((await db.Database.GetAppliedMigrationsAsync()).Order()))
            throw new InvalidOperationException();

        const string service = InstallationStores.ServiceIdValue;
        var installed = await db.ServiceInstallations.SingleAsync(x => x.ServiceId == service);
        if (installed.Status != InstallationStatus.Completed)
            throw new InvalidOperationException();

        var version = await SharedSettingAggregate.ReadVersionAsync(db) ?? throw new InvalidOperationException();
        var json = await db.Database.SqlQuery<string>(
            $"SELECT values_json AS \"Value\" FROM service_settings WHERE service_id = {service}").SingleAsync();
        var settings = RecoverySettings(json);
        var admin = settings["admin.username"].Trim();
        var normalized = IdentityValueNormalizer.Normalize(admin);
        var operatorName = await (from p in db.PasswordCredentials
                                  join a in db.Accounts on p.AccountId equals a.Id
                                  where a.IsActive && p.UsernameNormalized == normalized
                                  select p.Username).SingleAsync();
        if (!string.Equals(operatorName, admin, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException();

        var clients = await db.AppRegistrations.OrderBy(x => x.Id).ToListAsync();
        if (clients.Any(x => x.ClientType is not (OidcClientType.Public or OidcClientType.Confidential)))
            throw new InvalidOperationException();
        var keyIds = await db.SecurityKeys.OrderBy(x => x.Id).Select(x => x.Id).ToListAsync();
        var connection = db.Database.GetDbConnection();
        var accounts = await db.Accounts.CountAsync();
        var plan = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(new
        {
            service, connection.DataSource, connection.Database, installed.CreatedAtUtc, version, accounts, keyIds,
            clients = clients.Select(x => new { x.Id, x.IsActive, x.ClientType })
        })))[..24];
        Console.WriteLine($"SignaCore completed installation. Accounts={accounts}, applications={clients.Count}, " +
            $"signing keys={keyIds.Count}, settings version={version}.");
        if (confirmation is null)
            return plan;
        if (confirmation != plan)
            throw new InvalidOperationException();

        var now = DateTimeOffset.UtcNow;
        var replacements = new List<object>();
        foreach (var client in clients.Where(x => x.ClientType == OidcClientType.Confidential))
        {
            var secret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            client.AppSecretHash = BCrypt.Net.BCrypt.HashPassword(secret);
            if (client.IsActive)
                replacements.Add(new { client.AppId, Secret = secret });
        }

        // Preserve account and grant IDs, audit and token-family links. Retire all pre-restore capabilities.
        await db.AuthorizationCodes.ExecuteDeleteAsync();
        await db.AuthorizationRequests.ExecuteDeleteAsync();
        await db.LogoutRequests.ExecuteDeleteAsync();
        await db.BrowserSessionTickets.ExecuteDeleteAsync();
        await db.Otps.ExecuteDeleteAsync();
        await db.ManagementBearerSessions.ExecuteDeleteAsync();
        await db.RefreshTokens.Where(x => !x.IsRevoked)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.IsRevoked, true));
        await db.IdentitySessions.Where(x => x.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now)
                .SetProperty(x => x.RevocationReason, "administrative"));
        await db.SecurityKeys.ExecuteDeleteAsync();
        await db.Database.ExecuteSqlAsync($"DELETE FROM service_data_protection_keys WHERE service_id = {service}");

        var restored = JsonSerializer.Serialize(settings);
        var changed = await db.Database.ExecuteSqlAsync($"""
            UPDATE service_settings SET values_json = {restored}, version = {checked(version + 1)},
                updated_at_utc = {now.UtcDateTime}, updated_by = 'offline-recovery', restart_required = {false}
            WHERE service_id = {service} AND version = {version}
            """);
        if (changed != 1)
            throw new InvalidOperationException();
        await new EfCoreManagementAuditWriter<IdentityDbContext>(db).RecordAsync(
            ManagementAuditEvent.Create(
                ManagementAuditOperator.Create(WellKnownManagementAuditOperatorSources.System, "offline-recovery"),
                ManagementAuditAction.Parse("installation.keys.recovered"),
                ManagementAuditTarget.Create(ManagementAuditTargetType.Parse("Installation"), service),
                ManagementAuditOutcome.Success, occurredAtUtc: now,
                securityDescription: "Replaced installation credentials and invalidated sessions on a restored database."),
            CancellationToken.None);
        await db.SaveChangesAsync();

        // Publish new material before commit. Existing files are never overwritten.
        WriteCredentials(Path.Combine(directory, "clients.json"), replacements);
        var store = new BootstrapFileStore(InstallationStores.ServiceId, BootstrapStore.CreateProviderRegistry(),
            Path.Combine(directory, "signacore.bootstrap.json"));
        store.Create(new BootstrapConfiguration(InstallationStores.ServiceId,
            new BootstrapDatabaseConfiguration(database.Provider, database.ServerVersion, database.ConnectionString),
            Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))));
        await tx.CommitAsync();
        return plan;
    }

    private static Dictionary<string, string> RecoverySettings(string json)
    {
        var registry = SharedSettingComposition.CreateRegistry(isDevelopment: false, validateManagementUpdateRules: true);
        var definitions = registry.Definitions.ToDictionary(d => d.Key, StringComparer.Ordinal);
        var settings = new Dictionary<string, string>(StringComparer.Ordinal);
        using var document = JsonDocument.Parse(json);
        foreach (var property in document.RootElement.EnumerateObject())
        {
            if (RetiredSettingKeys.IsRetired(property.Name))
                continue;
            var definition = definitions[property.Name];
            if (!definition.IsSensitive)
                settings.Add(property.Name, property.Value.GetString() ?? throw new InvalidOperationException());
        }

        // No plaintext secrets can be reconstructed. Keep application grants but leave external
        // providers and outbound telemetry offline until the operator supplies new credentials.
        settings["sms.bypass_phones"] = "[]";
        settings["wechat.app_id"] = "";
        settings["ldap.enabled"] = "false";
        settings["ldap.default_directory_key"] = "";
        settings["consul.discovery.enabled"] = "false";
        settings["consul.discovery.register"] = "false";
        settings["consul.discovery.deregister"] = "false";
        settings["loki.uri"] = "";
        settings["loki.allow_no_authentication"] = "false";
        settings["opentelemetry.otlp_endpoint"] = "";
        if (registry.Validate(settings.ToDictionary(p => p.Key, p => (string?)p.Value)).Errors.Count != 0)
            throw new InvalidOperationException();
        return settings;
    }
}
