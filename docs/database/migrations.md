# Migrations

## Assemblies

| Provider | Migration project |
| --- | --- |
| PostgreSQL | `src/SignaCore.Database/SignaCore.Database.csproj` |
| SQLite | `src/SignaCore.Database.Migrations.Sqlite/SignaCore.Database.Migrations.Sqlite.csproj` |

## History

The migration series creates the identity schema, adds login/audit records, normalizes identity values, enforces one OTP state per scope, binds refresh tokens to applications, enables application-scoped LDAP/SMS access, adds OTP optimistic concurrency, enables application-scoped WeChat access, adds the per-application access-token audience mode, adds `system_settings` and `installation_state` so the business database becomes the configuration authority, adds `app_exchange_trusts` plus `refresh_tokens.source_app_id` for cross-application refresh grants, adds the shared ServiceMantle `service_installations` table with a fail-closed adoption backfill (ServiceMantle issue #70), drops `installation_state` now that `service_installations` is the runtime installation authority (ServiceMantle issue #128), adds the shared `service_data_protection_keys` ring, drops the legacy `data_protection_keys` table now that the shared ring is the only key store (ServiceMantle issue #491), and finally adds `authorization_requests` for the shared OIDC login continuation state (SignaCore issue #66), `identity_sessions` for the shared server-side identity session authority (SignaCore issue #95), `authorization_codes` for the shared short-lived authorization codes with their atomic one-time consumption (SignaCore issue #50), and the refresh-token family columns — `family_id`/`parent_id`/`identity_session_id`/`scope`/`auth_time`/`consumed_at` with their checks, restrictive references, and the singleton-root backfill — plus the deferred `authorization_codes.refresh_family_id` reference (SignaCore issue #97), and `logout_requests` for the prepared-logout continuation state with its digest handle, five-minute lifecycle, and restrictive client reference (SignaCore issue #68). Finally, `RetireSystemSettings` drops the legacy `system_settings` table under an in-transaction guard — on PostgreSQL a `DO`/`RAISE EXCEPTION` block, on SQLite a temp-table `CHECK` constraint — that refuses the drop while unmigrated legacy rows remain and the shared `service_settings` aggregate does not exist; its `Down` deliberately throws instead of recreating an empty table (ServiceMantle issue #556, see [System settings retirement](./system-settings-retirement.md)). The PostgreSQL-only `AlignPostgreSqlLegacyTextColumns` migration afterwards aligns the model's column types with the physical schema of the 37 `text` columns the early migrations created — it changes no physical schema and no stored value, and its `Down` is deliberately empty (SignaCore issue #269). The closing `UnmapLegacyAuditLogs` migration removes the legacy `audit_logs` mapping from the model while deliberately applying no schema operation: the physical table and its history rows are retained as-is, nothing writes to or reads from the table anymore, and fresh databases still create it through the historical migrations (ServiceMantle issue #132). `AddBrowserSmsLoginStorage` adds the browser SMS login storage (SignaCore issue #443): `identity_sessions.password_credential_id` becomes nullable beside a new restrictive, indexed `sms_user_login_id` reference to `user_logins`, with the `CK_identity_sessions_auth_method_reference` check requiring exactly the reference that matches `auth_method` (`Password` or `Sms`); `authorization_requests` gains `sms_code_send_count` (non-null, database default 0, check `>= 0`); and the `oidc_rate_limit_buckets` policy check admits `oidc-sms-code`. Existing sessions are `Password` rows and existing continuations start at a count of 0. PostgreSQL applies it as in-place `ALTER` statements in one transaction; SQLite rebuilds the three tables and preserves every row and index, but the rebuild spans several transactions and changes the physical column order, so back up the file before upgrading. Its `Down` fails closed, changing nothing, while any `Sms` session or `oidc-sms-code` bucket row remains; otherwise it restores the previous schema without backfilling or defaulting `password_credential_id`. Applied history is immutable: earlier migration files are never edited or deleted.

`WidenOidcAuthorizationCorrelationValues` (SignaCore issue #638) widens
`authorization_requests.state` to `varchar(2048)` and both authorization nonce columns to
`varchar(1024)` on PostgreSQL. The upgrade preserves existing rows. The PostgreSQL downgrade
requires that all three columns fit the previous 128-character width. It fails without changing
the schema or data while longer rows remain. SQLite already stores the fields as `TEXT` and records
only the model change. After a SQLite downgrade, a previous binary rejects any still-pending login
continuation with a nonce over 128 characters.

## Creating a migration

Select the appropriate startup factory and migration project, generate the migration with `dotnet ef`, review all generated SQL semantics, and repeat for every supported provider. Never copy a provider-specific migration blindly between projects.

The repository sets `UseArtifactsOutput`, so `dotnet ef` cannot find its own MSBuild targets under the
default path and fails with `The target "GetEFProjectMetadata" does not exist in the project`. Point it
at the artifacts intermediate directory instead, and use a tool version that matches the EF Core
packages in `Directory.Packages.props`:

```bash
dotnet ef migrations add <Name> \
  --project src/SignaCore.Database/SignaCore.Database.csproj \
  --msbuildprojectextensionspath artifacts/obj/SignaCore.Database
dotnet ef migrations add <Name> \
  --project src/SignaCore.Database.Migrations.Sqlite/SignaCore.Database.Migrations.Sqlite.csproj \
  --msbuildprojectextensionspath artifacts/obj/SignaCore.Database.Migrations.Sqlite
```

## Deployment

The host provisions the database where supported and applies the selected provider's migrations at startup. Production deployments should back up data, use a database principal with the required migration permissions, serialize schema upgrades, and verify the EF migrations history after rollout. Upgrades that cross the `RetireSystemSettings` migration must follow the staged bridge procedure in [System settings retirement](./system-settings-retirement.md).

## Management key ring on PostgreSQL (0.1.9 regression)

Release 0.1.9 ships ServiceMantle `0.1.0-alpha.7`, whose EF Core Data Protection key repository
opened a user-initiated transaction directly. On PostgreSQL the identity database keeps Npgsql's
retrying execution strategy enabled (`EnableRetryOnFailure`, the production default this project
does not turn off), and that strategy rejects user-initiated transactions, so a 0.1.9 deployment
on PostgreSQL cannot persist the management Data Protection key ring: `service_data_protection_keys`
stays empty, every management login fails with `data_protection_keys.storage_error`, and the
admin console has no usable session. SQLite deployments are unaffected.

The fix consumes ServiceMantle `0.1.0-alpha.10` (ServiceMantle issue #559), which runs the whole
store transaction inside the execution strategy. The first release pinning `0.1.0-alpha.10` is the
first fixed version; its release notes must mark 0.1.9 as affected. Until that release is out,
0.1.8 → 0.1.9 PostgreSQL upgrades must not be treated as smooth.

Upgrade and rollback boundaries for the fixed version:

- No key-ring schema change is involved: `service_data_protection_keys` and its lineage are the
  same as 0.1.9's. An upgrade from 0.1.9 does cross the later `RetireSystemSettings` migration;
  when legacy `system_settings` rows remain, follow the staged bridge procedure in
  [System settings retirement](./system-settings-retirement.md).
- The first management login after the upgrade writes the initial encrypted key row. A failed or
  cancelled write leaves no partial row and reports only the fixed `data_protection_keys.storage_error`
  category; root key material, plaintext key XML, ciphertext, connection strings, passwords, and
  cookies never reach logs, diagnostics, or HTTP responses.
- Rolling the application version back never executes `Down` migrations and never deletes
  `service_data_protection_keys` rows: startup only migrates forward, and the ring survives a
  version rollback intact. To actually run an older version again, restore the pre-upgrade backup
  of the database together with the root key and bootstrap file, per
  [System settings retirement](./system-settings-retirement.md).
- Cookies issued before an upgrade from 0.1.8 are not carried over: 0.1.9 drops the legacy
  `data_protection_keys` store instead of migrating it, so administrators sign in again after the
  upgrade. Cookies issued by a fixed version stay valid across rebuilds and version changes that
  read the same ring.

## Startup migration gate

At startup, `InstallationStartup` runs the shared ServiceMantle startup database gate (`StartupDatabaseGate`) through an internal executor before any installation-state resolution, legacy configuration import, or snapshot loading happens. The orchestration applies a limited, read-only observation to the target and only allows migration to proceed from an `Empty` or `PendingMigration` state:

| Observed history and objects | Outcome |
| --- | --- |
| SQLite file missing, or target schema has no application objects and no history | `Empty` — full migration runs |
| Applied history is a strict prefix of the current lineage | `PendingMigration` — full migration runs |
| Applied history equals the current lineage | Executor skipped; startup continues |
| Any applied migration id unknown to this build | `version_too_new` — startup fails closed |
| Known history with gaps, or an empty history beside existing application tables/views | `inspection_failed` — startup fails closed; unknown databases are never adopted |
| Post-execution re-inspection not at the current version | `final_state_invalid` — startup fails closed |

The observation only reads the migration schema the connection actually uses (its history table plus that schema's object catalog); the history table and EF's own lock table are not application objects, and any other table or view counts even when empty. Read-only observation never creates the SQLite file, the history table, or any data.

Target preparation stays before the outer initialization lock through the existing shared target
providers. The gate disables its own target preparation because it offers no preparation-only
entry: moving that stage into the gate would migrate before the legacy-row pre-check. Each direct
call creates a fresh receipt and an isolated provider without starting its hosted services. The
gate's scope borrows the executor and database context; installation resolution continues using
the same caller-owned context after the scope and provider are released.

The executor's `ExecuteAsync` owns the full SignaCore migration workflow (formerly `SchemaMigrator`), so the PostgreSQL expand/backfill/contract phases, normalized-value collision checks, and OTP uniqueness checks are unchanged.

Locking:

- PostgreSQL keeps SignaCore's original outer advisory lock, which still serializes the whole startup phase (migration, installation resolution, legacy import, snapshot loading). Inside it, the shared migration lock is acquired through the real `PostgreSqlMigrationLockProvider` under the fixed service id `signacore`, with a fixed 30-second wait budget that covers only that lock — not the rest of startup. The lock order is fixed: outer lock → shared migration lock → shared release → installation resolution/import → outer release. The two locks use different keys; the old lock is never re-acquired.
- SQLite is declared a single-process local-file deployment. The shared single-instance overload serializes migrations per canonical local file target within the process. SignaCore does not claim cross-process or multi-host migration coordination for SQLite.
- Failures of the gate surface as a fixed error code and fixed message (for example `SignaCore startup database migration failed (migration.inspection_failed).`) before any setup code is issued; original exceptions, inner exceptions, and connection secrets never reach this diagnostic. Caller cancellation is honored throughout and takes precedence over success or failure.

## Rename note

Existing migration IDs and table names are unchanged. The new assemblies contain the same migration lineage under the `SignaCore` namespace, so an existing database remains compatible when the connection string is retained.

## ApproveAccessTokenDelegation

The PostgreSQL and SQLite migrations add a non-null allow_delegation column with a false default on app_exchange_trusts. No existing source is granted access-token delegation. Revoke before downgrade to avoid losing the approval history in the active table. See [ADR 0012](../adr/0012-access-token-delegation.md).

## BrowserSessionBootstrap

Both providers add a nullable identity_sessions.browser_source_id and two tables for directed browser_session_trusts and single-use browser_session_tickets. Existing hosted sessions have no source restriction. No trust is seeded. Stop old writers before enabling any trust. Before rolling back binaries, disable the feature, revoke all sessions with a non-null browser_source_id and clear pending tickets. The Down migration also revokes these sessions before dropping the source column. Back up the database before migration.

## RetireDirectGrants

This is a breaking storage upgrade after EmbeddedAuthorization. Stop all issuer writers and
back up the database, configuration and keys. Verify a restore before upgrading. Count live
direct grants in refresh_tokens with identity_session_id IS NULL, is_revoked false and
expires_at later than the current instant. Let them expire or obtain approval to revoke them
before upgrading. A nonzero count fails the direct_grant_cutoff check before data changes.

Both providers remove sessionless refresh rows, revoke browser bootstrap sessions and their
refresh families, and drop browser_session_tickets, browser_session_trusts and
identity_sessions.browser_source_id. Existing revocation timestamps remain authoritative.
Only session-bound refresh families survive. The identity session, scope and authentication
time are mandatory. The four direct-grant source columns and obsolete indexes are removed.
Keep app_exchange_trusts for delegated access and embedded_trusts for session handoff.

Check migration history, foreign keys, discovery, JWKS, sign-in, refresh, replay refusal and
logout before returning to service. A binary downgrade alone fails the migration gate. Down
can restore the previous schema but cannot recover removed data. For a failed cutover, keep
traffic isolated and restore the verified pre-upgrade backup and matching image together.
Reconcile any subsequent revocations before reopening. Never reactivate historical grants.
