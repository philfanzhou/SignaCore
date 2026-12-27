# Offline recovery after losing the installation keys

Use this procedure only when the original bootstrap and signing material are irretrievable. With intact keys, use the ordinary matched backup procedure. A replacement key cannot read previous protected settings. The ordinary host continues to reject mismatches. Recovery requires no HTTP endpoint, schema change or previous key.

## Prerequisites

1. Keep an immutable, readable backup. Restore to a **new, isolated database** at the exact migration level of this build. Restore dependent services and their objects to the same recovery point. Do not point this command at a live installation. Stop every writer. Restrict the recovery operator to this copy and block outbound traffic.
2. Verify the installation was completed. Retain the identity of the existing administrator and a way to sign in using its password. The tool checks the configured administrator against an enabled password account. It never promotes a user or resets a password.
3. Create an empty directory on private durable storage. Use an absolute path without symlinks, mode 0700 on Unix, or an owner-only ACL on Windows. Never put this directory under a web root, a shared mount, the repository or a log collector.
4. Inject the following process environment variables through protected deployment tooling. Do not put secrets on the command line. The command ignores normal bootstrap and database settings.

| Variable | Value |
|---|---|
| `SIGNACORE_RECOVERY_CONNECTION` | Connection string for the **restored copy**, with the intended new database credentials. This exact string goes into the new bootstrap. |
| `SIGNACORE_RECOVERY_DIRECTORY` | Absolute path of the empty private directory |
| `SIGNACORE_RECOVERY_PROVIDER` | `PostgreSQL` by default, or `SQLite` with an existing absolute local database path |
| `SIGNACORE_RECOVERY_SERVER_VERSION` | PostgreSQL major version, e.g. `18`. Omit for SQLite. |

## Run once on the isolated copy

Run from the published host directory. Containers must invoke the host assembly directly with access only to the restored target and private output path.

```sh
dotnet SignaCore.Host.dll --recover-keys
dotnet SignaCore.Host.dll --recover-keys --apply PLAN
```

First inspect the counts, database destination in the protected configuration and snapshot provenance. Replace `PLAN` with the preview identifier. It guards against a stale plan or accidentally changing targets, and grants no authorization. A successful preview writes no files or rows. The command never migrates or starts a listener. Exit 0 indicates success, 2 invalid arguments or missing inputs, and 1 a refused or failed recovery.

The apply transaction retains account IDs, password hashes, external login bindings, inactive states, application registrations, callbacks, scopes, admission and exchange grants, login history and existing audits. It invalidates old sessions, browser tickets, refresh tokens, management bearers, authorization requests and codes, logout requests and OTPs. It retires the old signing and management keys and replaces confidential-client secret hashes. Public clients stay public. Disabled applications stay disabled and receive no exported secret. A system audit entry records the recovery.

Secret settings are omitted. The command disables LDAP and Consul discovery, clears SMS bypass numbers, WeChat application identity and outbound telemetry destinations, then validates the candidate. Preserve the original issuer and account IDs. Reconfigure external providers from newly issued credentials. Restoring a database cannot recreate a provider account or a lost external secret.

## Controlled restart

For backups taken after the delegation import, check the restored rules under callback
and proxy settings and confirm the directed application trust before testing exchange.
Do not re-enter legacy rule arrays. Backups predating import still require those inputs.
Verify a permitted exchange and a denied exchange after restoring client credentials.
See [delegation rules](SharedSettings.md#delegation-rules).

- The tool creates `signacore.bootstrap.json` and `clients.json` without overwriting files. Protect both. Place the bootstrap alone at the protected installation path or set `Bootstrap__FilePath` to its absolute path. The client handoff is an array of `AppId` and `Secret` pairs for enabled confidential applications. Import each into its own authorized consumer's secret store. Do not distribute the whole file. Remove the handoff from temporary storage after confirming delivery.
- Unset the recovery variables. Start one normal host with no obsolete bootstrap-app seed, isolated from production traffic. It generates fresh signing and management keys. Verify JWKS and clear old verifier caches. Restart and verify the new keys persist. Verify an old cookie, token and client secret fail, then exercise the original administrator password, ordinary sign-in and a new client secret. Check disabled accounts and forbidden scopes remain denied.
- Reissue SMS, WeChat, directory and infrastructure credentials as needed, preserving account links and the original provider identity, SMS profile names and directory IDs. Generate a fresh OTP HMAC key when restoring SMS. Test SMS-only accounts separately before opening their access. Do not enable a bypass. Reconcile post-backup revocations, authorization changes and deletions before admitting traffic.

## Failure and rollback

Credential output and a database transaction cannot commit atomically. The tool writes private files before committing database changes. Treat any partial output as confidential and untrusted until the command succeeds. If the result is uncertain or validation fails, quarantine the target and files, revoke any distributed replacement credentials, restore a clean copy from the untouched backup and preview again with a fresh directory. Never combine a new bootstrap with a previous database snapshot. Keep a new matched recovery point once acceptance succeeds.
