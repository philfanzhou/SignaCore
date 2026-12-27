using System.Data;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using ServiceMantle.Audit;
using ServiceMantle.Bootstrap;
using ServiceMantle.Configuration;
using ServiceMantle.Installation;
using ServiceMantle.Migration;
using ServiceMantle.Persistence.Relational.Mapping;
using ServiceMantle.Persistence.Relational.Stores;
using SignaCore.Database;
using SignaCore.Domain.Keys;
using SignaCore.Host.Bootstrap;
using SignaCore.Host.Configuration;
using SignaCore.Host.Installation;
using SignaCore.Host.Management;
using SignaCore.Host.Migration;

namespace SignaCore.Host.Startup;

/// <summary>
/// Everything that must happen before the application phase can be composed: open the business
/// database named by the bootstrap file, migrate it, and determine the installation state.
/// <para>
/// Database unavailability is a fatal startup error. There is no local persisted fallback, because
/// an instance cannot provide correct identity behavior while its authoritative identity database is
/// unreachable — starting anyway would only serve wrong answers convincingly.
/// </para>
/// </summary>
internal static class InstallationStartup
{
    public static Task<BootstrapPhaseResult> RunAsync(
        BootstrapConfiguration bootstrap,
        IConfiguration configuration,
        IHostEnvironment environment,
        ILoggerFactory loggerFactory,
        CancellationToken cancellationToken = default)
        => RunAsync(bootstrap, configuration, environment, loggerFactory, migrationExecutor: null, cancellationToken);

    /// <summary>
    /// Composition seam with an injectable migration executor for gate-level startup tests; the
    /// production entry always resolves the real SignaCore executor.
    /// </summary>
    internal static async Task<BootstrapPhaseResult> RunAsync(
        BootstrapConfiguration bootstrap,
        IConfiguration configuration,
        IHostEnvironment environment,
        ILoggerFactory loggerFactory,
        IDatabaseMigrationExecutor? migrationExecutor,
        CancellationToken cancellationToken = default)
    {
        var logger = loggerFactory.CreateLogger(typeof(InstallationStartup).FullName!);

        logger.LogInformation(
            "Bootstrap loaded from {Origin}: Provider={Provider}, Database={Database}",
            bootstrap.SourcePath ?? "the Development appsettings fallback",
            bootstrap.Database.Provider,
            BootstrapDiagnostics.DescribeEndpoint(bootstrap.Database));

        var masterKeyProvider = new BootstrapMasterKeyProvider(bootstrap.MasterKey);
        var currentSnapshotAccessor = new ServiceSettingCurrentSnapshotAccessor();
        var databaseOptions = BootstrapStore.ToDatabaseOptions(bootstrap.Database);

        await using var db = CreateDbContext(databaseOptions);

        var executor = migrationExecutor ?? new MigrationExecutor(db, databaseOptions);
        await using var startup = StartupDatabaseComposition.Create(databaseOptions, executor);
        await startup.PrepareAsync(cancellationToken);
        await using (await StartupDatabase.AcquireInitializationLockAsync(databaseOptions, cancellationToken))
        {
            // The retirement pre-check runs ahead of the migration gate: a database that still
            // holds unmigrated legacy system_settings rows must refuse the guarded drop with the
            // fixed, operator-readable reason instead of a closed migration error code. The
            // authoritative guard still lives inside the RetireSystemSettings migrations of both
            // providers; this check only makes the refusal explain itself.
            await RefuseUnmigratedLegacyRowsAsync(db, logger, cancellationToken);

            // The shared migration orchestration runs inside SignaCore's own outer initialization
            // lock: for PostgreSQL it acquires the service-scoped shared migration lock, runs the
            // limited observation, executes the full SignaCore migration workflow at most once, and
            // re-inspects before returning; SQLite serializes on the process-local single-instance
            // turn.
            await startup.RunMigrationAsync(logger, cancellationToken);

            // Completion checkpoint after the migration gate and its owned cleanup have settled:
            // original-token cancellation takes precedence over entering installation resolution.
            cancellationToken.ThrowIfCancellationRequested();

            var resolution = await StateResolver.ResolveAsync(db, cancellationToken);

            if (resolution.Phase == InstallationPhase.LegacyImportRequired)
            {
                logger.LogWarning(
                    "A database that already contains business data has no imported configuration. " +
                    "Running the protected legacy configuration import; first-run setup stays closed.");
                var importedVersion = await ImportLegacyConfigurationAsync(
                    db, configuration, masterKeyProvider, environment.IsDevelopment(), logger, cancellationToken);
                resolution = new InstallationResolution(
                    InstallationPhase.Completed, ConfigurationVersion: importedVersion, SetupCode: null);
            }

            // The durable installation identity is the service id; this Guid is only a stable
            // per-boot reference for the setup status surface.
            var runtimeState = new RuntimeState(
                resolution.Phase,
                Guid.NewGuid(),
                resolution.ConfigurationVersion);

            if (resolution.Phase != InstallationPhase.Completed)
            {
                return new BootstrapPhaseResult(
                    bootstrap,
                    resolution.Phase,
                    runtimeState,
                    masterKeyProvider,
                    SharedSnapshot: null,
                    ConfigurationEntries: null,
                    CurrentSnapshotAccessor: currentSnapshotAccessor,
                    PlaintextSetupCode: resolution.SetupCode?.Plaintext,
                    SetupCodeExpiresAt: resolution.SetupCode?.ExpiresAtUtc);
            }

            if (DelegationPolicy.HasLegacyInput(configuration))
            {
                await ImportDelegationAsync(db, configuration, masterKeyProvider, environment.IsDevelopment(), cancellationToken);
            }

            // The runtime snapshot authority is the shared loader: it reads the aggregate, decrypts
            // sensitive values with the shared protector, validates the complete candidate, and
            // activates it on the process-shared accessor instance. Failure never replaces an
            // existing snapshot and never rolls the installation back.
            var (sharedSnapshot, configurationEntries) = await ActivateSharedSnapshotAsync(
                databaseOptions, masterKeyProvider, currentSnapshotAccessor, environment.IsDevelopment(), cancellationToken);

            // The aggregate version is a long; the host's configuration-version surfaces are int.
            // Versions count from 1 and are monotonic, so a real deployment cannot cross
            // int.MaxValue — the activation boundary above fails closed before this cast.
            runtimeState = new RuntimeState(
                resolution.Phase,
                runtimeState.InstallationId,
                configurationVersion: (int)sharedSnapshot.Version);

            logger.LogInformation(
                "Loaded configuration snapshot: ServiceId={ServiceId}, " +
                "ConfigurationVersion={Version}, SettingCount={SettingCount}",
                InstallationStores.ServiceIdValue,
                runtimeState.ConfigurationVersion,
                sharedSnapshot.Values.Count);

            return new BootstrapPhaseResult(
                bootstrap,
                resolution.Phase,
                runtimeState,
                masterKeyProvider,
                sharedSnapshot,
                configurationEntries,
                currentSnapshotAccessor,
                PlaintextSetupCode: null,
                SetupCodeExpiresAt: null);
        }
    }

    /// <summary>
    /// The fail-fast half of the system_settings retirement guard: when the
    /// <c>RetireSystemSettings</c> migration is still pending and the database holds legacy rows
    /// this service never migrated into its shared aggregate, startup refuses with a fixed
    /// message naming the bridge-upgrade requirement. Existence only — no legacy value is read,
    /// and a missing legacy table (a database older than the shared stack, or a brand-new one)
    /// simply passes: the in-migration guard re-checks after the table exists and is empty.
    /// </summary>
    private static async Task RefuseUnmigratedLegacyRowsAsync(
        IdentityDbContext db,
        ILogger logger,
        CancellationToken cancellationToken)
    {
        List<string> pending;
        try
        {
            pending = (await db.Database.GetPendingMigrationsAsync(cancellationToken)).ToList();
        }
        catch (Exception exception) when (exception is DbException or InvalidOperationException)
        {
            // The observation could not run; the migration gate owns fail-closed observation of
            // unreadable databases.
            return;
        }

        if (!pending.Any(id => id.EndsWith("_RetireSystemSettings", StringComparison.Ordinal)))
        {
            return;
        }

        int unmigrated;
        try
        {
            unmigrated = await db.Database.SqlQuery<int>($"""
                SELECT (CASE WHEN EXISTS (SELECT 1 FROM system_settings)
                                  AND NOT EXISTS (
                                      SELECT 1 FROM service_settings
                                      WHERE service_id = {InstallationStores.ServiceIdValue})
                             THEN 1 ELSE 0 END) AS "Value"
                """).SingleAsync(cancellationToken);
        }
        catch (Exception exception) when (exception is DbException or InvalidOperationException)
        {
            // No legacy table on this database yet (or a brand-new one): the in-migration guard
            // decides once the table exists inside the migration transaction.
            return;
        }

        if (unmigrated == 1)
        {
            logger.LogError(
                "The legacy system_settings table still holds rows this service never migrated " +
                "into its shared service_settings aggregate; the retirement drop is refused.");
            throw new SettingsSnapshotException(
                "The legacy system_settings table still holds rows that were never migrated into " +
                "the shared service_settings aggregate, so this version refuses to drop it. " +
                "Upgrade once through a bridge build (any build that includes commit e45e9741 and " +
                "still migrates system_settings), let it activate the shared snapshot, stop every " +
                "old instance, and then apply this version. See " +
                "docs/database/system-settings-retirement.md.",
                []);
        }
    }

    /// <summary>
    /// The protected legacy configuration upgrade import: a pre-change deployment's effective
    /// configuration — appsettings, environment variables, and whatever the launcher injected — is
    /// read once through the product input adapter, mapped onto normalized keys, and written into
    /// the shared <c>service_settings</c> aggregate as its first version inside one caller-owned
    /// serializable transaction, together with the completed installation row it requires and the
    /// value-free product import audit.
    /// <para>
    /// The write goes only to the shared aggregate and the shared per-key audit rows; the legacy
    /// <c>system_settings</c> table is never written, no administrator is created, and the one-time
    /// setup code is never issued — anonymous setup stays closed. Failure rolls the whole attempt
    /// back and fails startup with key names and classification codes only.
    /// </para>
    /// <para>
    /// Idempotency and a concurrent second importer go through the optimistic-version path: the
    /// single write attempt carries expected version 0 and re-reads the authority inside its own
    /// attempt, so an aggregate another instance already committed makes this an idempotent
    /// re-run — the shared loader further down the startup path fully validates it — never a
    /// second import or a second import audit.
    /// </para>
    /// </summary>
    /// <returns>The aggregate version this startup observed after the import settled.</returns>
    private static async Task<int> ImportLegacyConfigurationAsync(
        IdentityDbContext db,
        IConfiguration configuration,
        IMasterKeyProvider masterKeyProvider,
        bool isDevelopment,
        ILogger logger,
        CancellationToken cancellationToken)
    {
        // The product input rules live in the thin adapter; nothing is persisted while reading.
        var (legacyValues, importedKeyCount) = LegacyInput.ReadComplete(
            configuration);

        var changes = SharedSettingComposition.BuildSeedChanges(legacyValues);

        var updateService = new ServiceSettingUpdateService(
            InstallationStores.ServiceId,
            SharedSettingComposition.CreateRegistry(isDevelopment),
            new EfCoreServiceSettingUpdateTransaction<IdentityDbContext>(db),
            SharedSettingComposition.CreateRootKeySource(masterKeyProvider));

        // PostgreSQL runs a retrying execution strategy; explicit transactions must be wrapped in
        // it, and every attempt starts from a cleared change tracker inside its own transaction, so
        // no tracked entity or audit row can survive into a retried attempt.
        var strategy = db.Database.CreateExecutionStrategy();
        var (importedVersion, importedThisRun) = await strategy.ExecuteAsync<(int Version, bool Imported)>(
            async () =>
        {
            db.ChangeTracker.Clear();

            await using var transaction = await db.Database.BeginTransactionAsync(
                IsolationLevel.Serializable, cancellationToken);

            // Re-read the authority inside this attempt: an aggregate committed by an earlier run
            // or a concurrent instance makes this an idempotent re-run.
            var existingVersion = await SharedSettingAggregate.ReadVersionAsync(db, cancellationToken);
            if (existingVersion is not null)
            {
                await transaction.RollbackAsync(cancellationToken);
                return ((int)existingVersion.Value, false);
            }

            var update = await updateService.UpdateAsync(
                new ServiceSettingUpdateCommand(
                    expectedVersion: 0,
                    changes,
                    SharedSettingComposition.LegacyImportOperator),
                cancellationToken);

            if (update.Status == ServiceSettingUpdateStatus.VersionConflict)
            {
                // Not a success: the committed aggregate — whoever wrote it — is only usable after
                // the authoritative re-read below; nothing is written and no audit is added here.
                await transaction.RollbackAsync(cancellationToken);
                return (await ReReadCommittedVersionAsync(db, cancellationToken), false);
            }

            if (!update.Succeeded || update.Version is not > 0)
            {
                // Validation, protection, and storage refusals are closed results; the rollback
                // below discards whatever the update staged inside its savepoint.
                throw new SettingsSnapshotException(
                    "The legacy configuration could not be imported into the shared service_settings " +
                    $"aggregate ({update.Status}). Affected keys: " +
                    $"{string.Join(", ", update.Errors.Select(error => $"{error.Key} ({error.ErrorCode})"))}. " +
                    "The installation stays unchanged; fix the reported problem and restart.",
                    update.Errors.Select(error => error.Key ?? error.ErrorCode).ToList());
            }

            var configurationVersion = checked((int)update.Version.Value);
            var now = DateTimeOffset.UtcNow;

            // The shared aggregate is written first, while the change tracker is still clean; the
            // installation row and the product audit are staged afterwards, in the same transaction
            // and the same single SaveChanges.
            var existingInstallation = await db.ServiceInstallations
                .AsNoTracking()
                .SingleOrDefaultAsync(
                    row => row.ServiceId == InstallationStores.ServiceIdValue,
                    cancellationToken);
            if (existingInstallation is null)
            {
                db.ServiceInstallations.Add(new ServiceInstallationEntity
                {
                    ServiceId = InstallationStores.ServiceIdValue,
                    Status = InstallationStatus.Completed,
                    CreatedAtUtc = now.UtcDateTime,
                    CompletedAtUtc = now.UtcDateTime,
                    Version = 1
                });
            }

            // The import audit is expressed with the shared audit model and staged by the shared
            // EF Core writer into service_audit_logs, inside the same transaction as the aggregate
            // and the installation row. It still carries no setting value.
            await new EfCoreManagementAuditWriter<IdentityDbContext>(db).RecordAsync(
                ManagementAuditEvent.Create(
                    ManagementAuditOperator.Create(
                        WellKnownManagementAuditOperatorSources.System,
                        displayName: "legacy-import"),
                    ManagementAuditAction.Parse("installation.legacy_import.completed"),
                    ManagementAuditTarget.Create(
                        ManagementAuditTargetType.Parse("Installation"),
                        InstallationStores.ServiceIdValue),
                    ManagementAuditOutcome.Success,
                    occurredAtUtc: now,
                    securityDescription:
                        $"Imported {importedKeyCount} legacy settings into the shared aggregate. " +
                        $"ConfigurationVersion={configurationVersion}."),
                cancellationToken);

            await db.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
            return (configurationVersion, true);
        });

        db.ChangeTracker.Clear();

        if (importedThisRun)
        {
            logger.LogInformation(
                "Legacy configuration import completed: ServiceId={ServiceId}, " +
                "ImportedKeyCount={ImportedKeyCount}, ConfigurationVersion={Version}",
                InstallationStores.ServiceIdValue,
                importedKeyCount,
                importedVersion);
        }
        else
        {
            logger.LogInformation(
                "Legacy configuration import skipped: an aggregate committed by an earlier run or " +
                "a concurrent instance already exists. ServiceId={ServiceId}, " +
                "ConfigurationVersion={Version}, no second import was written.",
                InstallationStores.ServiceIdValue,
                importedVersion);
        }

        return importedVersion;
    }

    /// <summary>
    /// The authoritative re-read after a version conflict: the aggregate another writer committed
    /// is only usable when it exists at all. The shared loader further down the startup path fully
    /// validates the committed snapshot; this read only decides between an idempotent continue and
    /// a fail-closed refusal.
    /// </summary>
    private static async Task<int> ReReadCommittedVersionAsync(
        IdentityDbContext db,
        CancellationToken cancellationToken)
    {
        var committedVersion = await SharedSettingAggregate.ReadVersionAsync(db, cancellationToken);
        if (committedVersion is null)
        {
            throw new SettingsSnapshotException(
                "The legacy configuration import hit a version conflict but no committed aggregate " +
                "could be re-read. The installation stays unchanged; restart to retry the import.",
                []);
        }

        return (int)committedVersion.Value;
    }

    // The normalized policy is one unit. Never append deployment array elements to a stored rule.
    internal static async Task ImportDelegationAsync(IdentityDbContext db, IConfiguration configuration,
        IMasterKeyProvider masterKeyProvider, bool isDevelopment, CancellationToken cancellationToken)
    {
        await db.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
        {
            db.ChangeTracker.Clear();
            await using var transaction = await db.Database.BeginTransactionAsync(
                IsolationLevel.Serializable, cancellationToken);
            var service = InstallationStores.ServiceIdValue;
            var version = await SharedSettingAggregate.ReadVersionAsync(db, cancellationToken)
                ?? throw new InvalidOperationException("A completed installation requires a settings aggregate.");
            var json = await db.Database.SqlQuery<string>(
                $"SELECT values_json AS \"Value\" FROM service_settings WHERE service_id = {service}")
                .SingleAsync(cancellationToken);
            using var stored = System.Text.Json.JsonDocument.Parse(json);
            if (stored.RootElement.TryGetProperty(DelegationPolicy.Key, out _))
            {
                return;
            }

            // Use the same baseline as the admin update path. Valid older aggregates may still
            // carry retired keys or unchanged optional telemetry settings.
            var command = new ServiceSettingUpdateCommand(version,
                new Dictionary<string, string?> { [DelegationPolicy.Key] = DelegationPolicy.LegacyJson(configuration) },
                SharedSettingComposition.LegacyImportOperator);
            var rootKey = SharedSettingComposition.CreateRootKeySource(masterKeyProvider);
            var recovery = new SettingRecovery(
                new EfCoreServiceSettingUpdateTransaction<IdentityDbContext>(db), rootKey, isDevelopment, command);
            var updates = new ServiceSettingUpdateService(InstallationStores.ServiceId, recovery.Registry, recovery, rootKey);
            var result = await updates.UpdateAsync(command, cancellationToken);
            if (!result.Succeeded)
            {
                throw new SettingsSnapshotException(
                    "Delegation settings could not be imported. Check the rules and settings version before restarting.",
                    [DelegationPolicy.Key]);
            }
            await transaction.CommitAsync(cancellationToken);
        });
    }

    /// <summary>
    /// Activates the shared snapshot with a bootstrap-owned loader over the shared aggregate. The
    /// accessor instance is the one the DI hosts keep using, so the bootstrap activation and the
    /// composed snapshot services observe the same process-local snapshot.
    /// </summary>
    private static async Task<(ServiceSettingSnapshot Shared, IReadOnlyDictionary<string, string?> ConfigurationEntries)>
        ActivateSharedSnapshotAsync(
            DatabaseOptions databaseOptions,
            IMasterKeyProvider masterKeyProvider,
            ServiceSettingCurrentSnapshotAccessor accessor,
            bool isDevelopment,
            CancellationToken cancellationToken)
    {
        var registry = SharedSettingComposition.CreateRegistry(isDevelopment);
        var store = new EfCoreServiceSettingStore<IdentityDbContext>(
            new BootstrapDbContextFactory(databaseOptions));
        using var loader = new ServiceSettingSnapshotLoader(
            InstallationStores.ServiceId,
            // Retired keys are dropped from the stored read: a leftover row from an older release
            // must not fail the activation with an unknown-key error (RetiredSettingKeys).
            new RetiredSettingKeyFilterSource(new ServiceSettingStoreSnapshotSource(store, registry)),
            registry,
            accessor,
            SharedSettingComposition.CreateRootKeySource(masterKeyProvider));

        var refresh = await loader.RefreshAsync(cancellationToken);
        if (!refresh.Succeeded || refresh.Snapshot is null)
        {
            // Fail closed, keys and classification codes only: an incomplete, damaged, or
            // undecryptable aggregate is never activated and never replaces an existing snapshot.
            var details = string.Join(
                ", ", refresh.Errors.Select(error => $"{error.Key ?? "<snapshot>"} ({error.ErrorCode})"));
            throw new SettingsSnapshotException(
                "The stored configuration snapshot is incomplete, damaged, or could not be " +
                $"decrypted with the configured root key. Affected keys: {details}. The " +
                "installation stays completed; fix the reported problem and restart.",
                refresh.Errors.Select(error => error.Key ?? error.ErrorCode).ToList());
        }

        // Bootstrap boundary narrowing of the long aggregate version: versions start at 1 and are
        // monotonic, so overflow means a corrupt row, which fails closed like any other damage.
        if (refresh.Snapshot.Version > int.MaxValue)
        {
            throw new SettingsSnapshotException(
                $"The shared configuration version {refresh.Snapshot.Version} exceeds the supported range.",
                []);
        }

        var (_, entries) = SharedSettingProjection.Project(refresh.Snapshot);
        return (refresh.Snapshot, entries);
    }

    /// <summary>
    /// Rotates the one-time setup code for an installation that is still <c>Pending</c>. Requires
    /// access to the bootstrap secret, takes the database lock, prints the new code once, and cannot
    /// touch a <c>Completed</c> installation.
    /// </summary>
    public static async Task<int> RotateSetupCodeAsync(
        IConfiguration configuration,
        IHostEnvironment environment,
        CancellationToken cancellationToken = default)
    {
        BootstrapConfiguration bootstrap;
        try
        {
            bootstrap = BootstrapStore.Load(configuration, environment);
        }
        catch (SignaCore.Host.Bootstrap.BootstrapException exception)
        {
            Console.Error.WriteLine(exception.Message);
            return 1;
        }

        var databaseOptions = BootstrapStore.ToDatabaseOptions(bootstrap.Database);
        await using var db = CreateDbContext(databaseOptions);

        await using var initializationLock =
            await StartupDatabase.AcquireInitializationLockAsync(databaseOptions, cancellationToken);

        ServiceInstallationEntity? installation;
        try
        {
            installation = await db.ServiceInstallations
                .AsNoTracking()
                .FirstOrDefaultAsync(
                    row => row.ServiceId == InstallationStores.ServiceIdValue,
                    cancellationToken);
        }
        catch (Exception exception)
        {
            // Most likely the schema has not been created yet, which is not something this command
            // should do on its own — migrating is the startup path's job.
            Console.Error.WriteLine(
                "Could not read the installation state. Start SignaCore once so it can create and " +
                $"migrate the database. Details: {exception.Message}");
            return 1;
        }

        if (installation is null)
        {
            Console.Error.WriteLine(
                "No installation state exists yet. Start SignaCore once so it can initialize the database.");
            return 1;
        }

        if (installation.Status == InstallationStatus.Completed)
        {
            Console.Error.WriteLine(
                "Installation is already completed. The setup code cannot be reissued.");
            return 1;
        }

        var setupCodeStore = InstallationStores.CreateSetupCodeStore(db);
        var issued = await setupCodeStore.RotateAsync(InstallationStores.ServiceId, cancellationToken);
        if (!issued.IsIssued && issued.ErrorCode == WellKnownSetupCodeErrorCodes.NotCreated)
        {
            // A pending row whose code was never issued (the recovery window after row creation)
            // has nothing to rotate; create the first code instead.
            issued = await setupCodeStore.CreateAsync(InstallationStores.ServiceId, cancellationToken);
        }

        if (!issued.IsIssued)
        {
            Console.Error.WriteLine(
                $"The setup code could not be reissued ({issued.ErrorCode}).");
            return 1;
        }

        Banner.WriteSetupCode(
            issued.SetupCode!.Reveal(),
            new DateTimeOffset(issued.ExpiresAtUtc!.Value));
        return 0;
    }

    private static IdentityDbContext CreateDbContext(DatabaseOptions databaseOptions)
    {
        var optionsBuilder = new DbContextOptionsBuilder<IdentityDbContext>();
        optionsBuilder.UseIdentityDatabase(databaseOptions);
        return new IdentityDbContext(optionsBuilder.Options);
    }

    /// <summary>
    /// A one-off factory over the bootstrap database options so the shared setting store can own
    /// its contexts during the bootstrap load, exactly like its DI registration does.
    /// </summary>
    private sealed class BootstrapDbContextFactory(DatabaseOptions databaseOptions)
        : IDbContextFactory<IdentityDbContext>
    {
        public IdentityDbContext CreateDbContext()
        {
            var optionsBuilder = new DbContextOptionsBuilder<IdentityDbContext>();
            optionsBuilder.UseIdentityDatabase(databaseOptions);
            return new IdentityDbContext(optionsBuilder.Options);
        }
    }
}
