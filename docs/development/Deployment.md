# Deployment

For a restored database without the original root key, follow [offline disaster recovery](DisasterRecovery.md).

Identity and antiforgery cookies are selected by the trusted effective request scheme, following
the canonical
[PS-18 / PS-19 contract](../oidc/CanonicalSemanticModel.md#plain-http-cookie-carrier-ps-18--ps-19).
HTTPS uses the original Secure cookies; plain HTTP uses separate non-Secure cookies and Data
Protection purposes. Successful prepared logout clears both
current-profile cookies; failed or replayed completion performs no successful cleanup.

Current database support is PostgreSQL 15+ and local-file SQLite (single-instance). Candidate
MySQL, MariaDB, SQL Server and Oracle deployments remain deferred under the
[database provider support decision](../database/provider-support-decision.md).

Runtime instance identifiers use the shared `InstanceId.CreateRandom` generator with the
`signacore-` prefix for each Bootstrap, Setup, or normal host build. The suffix remains 32
lowercase hexadecimal characters, generated anew as diagnostic metadata. Core-only startup
database composition creates no isolated runtime identity; its migration service identity remains
the stable `signacore` value.

## Build

Newly published release images contain both `linux/amd64` and `linux/arm64` under the same
tag. Docker selects the matching platform automatically, including ARM64 when Colima
runs an `aarch64` VM on Apple Silicon. Existing version tags are unchanged; use a
version published after multi-platform support was added. `docker buildx imagetools
inspect <image>:<tag>` lists
the platforms included in a published tag.

The Node and .NET SDK stages run on the build host and produce static web assets and
framework-dependent assemblies. The runtime base image and OS packages follow the
target architecture. CI builds both complete images only for a version tag, and publishing
waits for that check as well as the existing tests.


```bash
IMAGE_TAG=latest ./build.sh
```

This produces `signacore:latest` from `src/SignaCore.Host/Dockerfile`. The image builds the Vue admin application, restores and publishes `SignaCore.Host`, runs as the non-root `app` user, exposes port 5002, and starts `SignaCore.Host.dll`.

### Where base images come from

The .NET stages pull from Microsoft's container registry. Before the `Container image smoke` job
runs `build.sh`, CI pre-pulls the exact .NET base tags named by the Dockerfile through
`.github/scripts/docker-pull.sh`: `mcr.microsoft.com/dotnet/sdk:10.0` (kept as a floating tag,
not a digest) and `mcr.microsoft.com/dotnet/aspnet:10.0.16`. Each attempt has a 180-second timeout
and at most three attempts are made for transient failures or timeouts, so a stalled layer pull
cannot consume the job timeout. Default local builds keep the official
multi-platform Node `24-alpine` tag from the AWS public mirror
(`public.ecr.aws/docker/library/`). The Dockerfile has no `syntax` directive, which avoids an
additional Docker Hub frontend pull. Both AWS Public ECR and Docker Hub impose anonymous quotas;
shared runner egress can exhaust them even when a change is correct.

The final stage also runs a targeted `apt-get install --only-upgrade` of the Ubuntu `openssl` and
`libssl3t64` packages to clear CVE-2026-84782 from the pinned `aspnet:10.0.16` tag, of `apt` and
`libapt-pkg6.0t64` to clear CVE-2026-109518, and of `libc6` and `libc-bin` to clear
CVE-2026-136270. Only these packages are upgraded; once the base image carries the fixed versions
the step becomes a no-op, and the CI Trivy gate remains the independent guard.

CI uses `.github/scripts/resolve_official_image.py` with the fixed `node` or `postgres` profile.
It pulls Linux/amd64 content from AWS first, then the corresponding `docker.io/library/` official
repository only after two transient failures. Each source has at most two attempts, each pull has
a 180-second timeout, and retries wait five seconds. Missing manifests, invalid references,
unknown errors, or content/platform validation failures stop immediately. Cancellation stops
without publishing a reference. Both sources failing still fails the original check.

The profiles pin the same platform manifest digest across both sources:

| Profile | Tag | Linux/amd64 manifest digest |
| --- | --- | --- |
| Node | `24-alpine` | `sha256:83f1c388c31fb2e51f7cbd4dea949b96260798c98f206e8e4696bc93bd964e3a` |
| PostgreSQL | `15-alpine` | `sha256:25d430274d8a31184f9435cc5b2f56aff254952065bbbcac0c51acedb5a1d1e7` |

Maintainers must verify that both official sources contain identical content for the stated
version and platform before updating these pins and the Node allowlist in `build.sh`.
Docker validates the digest during pull; inspection also verifies the repository digest and
Linux/amd64 platform. Only the successful `repository:tag@digest` reference is exported.
`SIGNACORE_NODE_IMAGE` passes that fixed official reference through `build.sh` into the Dockerfile's
`NODE_IMAGE` build argument. Unlisted overrides are rejected. An ordinary `IMAGE_TAG=latest
./build.sh` invocation requires no resolver or override and retains its default platform behavior.
Each CI job independently exports `SIGNACORE_POSTGRES_IMAGE`. The container smoke tests and
integration Testcontainers use that pre-pulled reference. Local tests fall back to the plain
official Docker Hub tag when the variable is absent.

This recovery adds no runtime business configuration, credentials, database migration, or change
to required checks, scanning, SBOM, smoke, and real database contracts. Reverting the recovery
change and this documentation restores the single-source CI behavior, including its quota failures.
It cannot guarantee that either anonymous registry is always available.

The release job's BuildKit builder image still comes from Docker Hub on release tags. This
recovery does not change that publishing path; default-branch pushes and pull requests never
reach it.

## Publishing

Only a version tag publishes. A push to the default branch runs the full test and scan pipeline
and stops there: no image is pushed, and no moving tag names whatever the default branch currently
is. Every tag in the registry therefore names a release; a development build is verified by the
pull-request and default-branch pipelines themselves, not by a published image.

Earlier workflow versions published a moving `edge` tag; it stays where it last pointed and
receives no new manifests.

## Releasing

Releases are driven entirely by pushing a tag. No release is published by hand.

```bash
git tag v0.1.4 <commit-on-main>
git push origin v0.1.4
```

Release candidates use the same process with an `-rc.NUMBER` suffix:

```bash
git tag v0.1.8-rc.1 <commit-on-main>
git push origin v0.1.8-rc.1
```

The tag must use `vMAJOR.MINOR.PATCH` or `vMAJOR.MINOR.PATCH-rc.NUMBER`; CI rejects anything
else. The GitHub Release is titled after the tag, and the image version is the tag without the
`v` prefix. See [Releasing](Releasing.md) for the release checks.
Pushing it runs the full
pipeline — build, unit tests, integration and HTTP contract tests, the image vulnerability scan, the
containerised first-run and smoke assertions, and the database contract matrix — and only if all of
it passes does the release happen, in two steps:

1. **Publish GHCR Image** builds and pushes `ghcr.io/philfanzhou/signacore` with provenance and an
   SBOM attached. A stable release updates the exact version, the `MAJOR.MINOR` line, and `latest`.
   A release candidate publishes only its exact immutable version and never moves either stable
   channel.
2. **Publish GitHub Release** creates the release for the tag, quoting the digest that was actually
   published and appending GitHub's generated changelog. Release candidates are marked as GitHub
   pre-releases; stable versions are marked latest.

Because the release job runs last, a release only ever exists for a tag whose tests passed and whose
image is pullable. A tag whose pipeline fails publishes neither; fix the cause, then tag a new
version rather than moving the failed tag.

Re-running the workflow for a tag that already has a release leaves that release untouched, so notes
edited afterwards are never overwritten.

## Prepare persistent bootstrap storage

The launcher no longer carries application secrets. Everything except the database connection and the
external root key lives in the business database and is managed through first-run setup and the
administration pages.

Create a persistent directory next to `start.sh` and make it writable only by the container runtime
identity:

```bash
mkdir -p ./config
chmod 700 ./config
```

On the first start, leave the directory empty. SignaCore stays live, prints a one-time bootstrap
credential to standard output, and serves `/bootstrap`. The protected form tests the database and
creates this exact file atomically, generating the master key for a new installation. Restarting
SignaCore issues a new credential and invalidates the previous one:

```json
{
  "Database": {
    "Provider": "PostgreSQL",
    "ServerVersion": "15",
    "ConnectionString": "Host=db;Database=signacore;Username=signacore;Password=replace-me"
  },
  "MasterKey": "generated-cryptographically-random-root-key"
}
```

For migration or recovery, select existing installation and submit the existing key as a write-only
value. There is no separate master-key file. Losing the resulting bootstrap file means protected RSA
private keys and secret settings become undecryptable; back it up with the database.

See [Configuration](./Configuration.md#bootstrap-file) for the full schema.

## Run

`start.sh` defaults to image `signacore:latest` and container `signacore`:

```bash
./start.sh
```

The script mounts `./config` read-write at `/app/config` and `./data` at `/app/data`, where bootstrap
applications and other mutable runtime data may be stored. It resolves the requested tag to its image
ID before changing containers, waits for `/health/live`, then waits for `/health/ready`, and restores
the previous container automatically when startup, health verification, or the deployment script
itself fails or is interrupted. `curl` is required on the deployment host.

With no bootstrap file, readiness stays false until an operator completes `/bootstrap`; an empty
database then enters `/setup` and remains not ready until first-run setup completes. The launcher
recognizes both states and keeps the container running instead of rolling back. See
[First-run setup](./FirstRunSetup.md).

The launcher gives the old container 35 seconds to shut down cleanly. A rollback restores the prior
container image and configuration, but it does not reverse database migrations; keep migrations
backward-compatible and take a verified database backup before deployment.

Startup uses one core-only ServiceMantle container for the preparation and migration stages.
It registers no hosted services or startup identity. Preparation runs before the historical outer
initialization lock; the legacy pre-check runs inside that lock before migration, then installation
resolution follows. Each migration run has a fresh receipt and explicitly skips preparation;
the caller retains ownership of its executor and DbContext. Shared preparation owns the only
observe/create/confirm sequence. The product preserves fixed provider error classifications from
its invocation-local observations, and delegates an initially dirty SQLite target to EF's native
open without enabling shared WAL checkpointing. No target creation or committed migration is
rolled back by a later failure or cancellation.

Startup prepares a missing PostgreSQL database target through the shared ServiceMantle preparation
provider (see [First-run setup](./FirstRunSetup.md#database-target-preparation-at-startup)). An
already-connectable target is used as-is without any maintenance-database access; a missing target
is created as an ordinary PostgreSQL database owned by the configured role, so a rollback to an
older binary keeps reading it unchanged. Start failures on the preparation step are reported with
the fixed closed classifications (for example authentication or connection failures) instead of raw
driver errors, and never include the connection string or credentials.

On SQLite, startup prepares the file target through the shared ServiceMantle preparation provider
under a narrowed path contract (see
[First-run setup](./FirstRunSetup.md#sqlite-target-preparation-and-the-absolute-path-contract)):
the `Data Source` must be a platform-absolute canonical file path. Deployments that completed first
install already satisfy this; a hand-edited bootstrap file naming a relative path, a
`|DataDirectory|` form, or a `file:` URI must be corrected to an absolute path during upgrade, or
the new version refuses to start with a fixed message. The preparation provider creates a missing
target as an ordinary SQLite file an older binary keeps reading after a rollback; existing
WAL-mode databases keep their journal mode. Start failures on the preparation step are reported
with fixed closed classifications and never include the connection string.

The launcher owns only deployment concerns, overridable through the environment:

| Variable | Default | Purpose |
| --- | --- | --- |
| `IMAGE_NAME`, `IMAGE_TAG` | `signacore:latest` | Image to deploy |
| `CONTAINER_NAME` | `signacore` | Container name |
| `PORT` | `5002` | Host port |
| `CONFIG_DIR` | `./config` | Writable persistent bootstrap mount |
| `DATA_DIR` | `./data` | Mutable data mount |
| `TZ` | `Asia/Shanghai` | Container timezone |
| `APP_TITLE` | container name | Title of the bootstrap and setup pages only; once first-run setup completes, the managed `app.title` setting titles the console and this variable is inert (reported as a legacy override) |

## Health endpoints

| Endpoint | Meaning | Used by |
| --- | --- | --- |
| `/health/live` | The process is running; once configured, database liveness is also checked | Launchers deploying a new instance, so bootstrap/setup pages can be reached |
| `/health/ready` | Installation is completed, the configuration snapshot is valid, database initialization is complete, and signing keys are ready | Load balancers and orchestrators |
| `/health` | Compatibility alias for readiness | Existing checks |

A pending-setup instance is live but not ready, so it never receives authentication traffic.

## Production checklist

- Choose HTTPS at the service or a trusted reverse proxy when transport confidentiality is
  required. HTTP sends management passwords and Bearer credentials in plaintext; SignaCore does
  not force HTTPS for management routes.
- Prepare the writable persistent bootstrap directory, complete protected bootstrap configuration,
  restrict the resulting file to mode `0600`, and back it up.
- Set `reverse_proxy.known_proxies` through the authenticated settings page when TLS terminates at
  a non-loopback proxy; the legacy projection is `ReverseProxy:KnownProxies`. The activated
  database snapshot alone supplies this business setting. See the [proxy trust boundary](#proxy-trust-boundary).
- The built-in console uses a 15-minute in-memory management Bearer and requires sign-in after a
  page reload. Its requests omit Cookie credentials. Preserve its one Bearer header on supported
  management routes; do not add an `Authorization` header to Cookie clients' requests, since a
  request carrying one selects Bearer and ignores the Cookie (see
  [Management bearer authentication](./ManagementBearerSessionSchema.md#authentication-scheme)).
- Use a production database and verify the selected provider's migrations.
- Complete first-run setup and record the administrator credentials in your secret manager.
- Set the JWT audience expected by downstream services; the issuer follows the public base URL.
- Publish `/.well-known/openid-configuration` and JWKS through the public base URL.
- Point orchestrator and Consul health checks at `/health/ready`.
- When Consul registration is enabled, set `Consul:Discovery:Deregister=true` and give every
  instance its own `ServiceDiscovery:Address` / `ServiceDiscovery:Port` (environment variables
  `ServiceDiscovery__Address` / `ServiceDiscovery__Port`); a non-loopback Consul agent must be
  reached over HTTPS. Registration changes take effect after a restart — see
  [Consul integration](./ConsulIntegration.md).
- Scrape `/metrics` with a dedicated registered application's `X-Admin-AppId` / `X-Admin-AppSecret`
  headers (see [Configuration](./Configuration.md#metrics-and-traces)) and connect logs/traces to
  the chosen observability backend; the OTLP endpoint accepts `http` and `https` alike, so
  protect the collector link at the infrastructure level when needed.
- Remove legacy application-setting environment variables from the launcher; startup logs any that
  remain.
- Run the verification steps after deployment.

## Shared OIDC rate limits

On PostgreSQL, every replica counts the interactive OIDC rate limits in one shared database budget
(see the [OIDC security contract](../oidc/Security.md#rate-limit-contract)). All replicas must use
the same database, the same bootstrap root key, and the same release:

- Upgrade and roll back all replicas together. A replica of an older release keeps a per-process
  budget, so while versions are mixed the cross-replica budget does not hold.
- Changing the root key resets every shared budget.
- Each protected OIDC request runs one short database statement. Size the database connection
  capacity for it; when the database cannot answer within 2 seconds those requests receive `503`.

SQLite deployments are single-instance and keep an in-process budget.

## Backup and recovery

Two artifacts must be backed up together, because they are only useful as a set:

1. the business database, which now holds global configuration alongside identity data;
2. the bootstrap file, which names the database and contains the external root key.

Restoring the database without the matching root key leaves stored signing keys and secret settings
undecryptable. Startup fails closed in that case, naming the affected setting keys — it does not
silently rotate or replace signing keys.

## Upgrading a pre-bootstrap deployment

1. Build and distribute the new image.
2. Create the bootstrap file using the currently deployed connection string and the value the
   deployment previously supplied as `RSA_MASTER_KEY`. The key derivation is unchanged, so stored
   signing keys remain decryptable.
3. Leave the existing legacy environment variables in place for one start. Migrations bring the
   schema up to date and adopt the database into the shared `service_installations` installation
   state, and because business data already exists SignaCore runs the protected legacy import instead
   of exposing `/setup`.
4. Confirm startup reported a completed import, then remove the legacy variables from the launcher and
   redeploy. Anything still supplied is logged as an ignored legacy override.
5. Change settings from then on through the administration pages, followed by a coordinated rolling
   restart.

## Minimum supported upgrade version

The oldest supported direct upgrade source is SignaCore `0.1.1`. That release introduced one-way
digests for stored refresh tokens and converted existing plaintext values during startup. Current
startup no longer performs that one-time plaintext-to-digest conversion.

Before upgrading a deployment older than `0.1.1`, clear all rows from `refresh_tokens`. Existing
sessions will no longer be refreshable, so users must sign in again after the upgrade. The table
schema and refresh-token digest format are unchanged.

# Public browser Origins

Administrators register exact Origins on active Public applications through the authenticated
management API. `POST /oauth2/token` and `GET /oauth2/userinfo` admit only the matching
application's registered Origin on actual responses. Preflights check the active Public Origin
union and the endpoint's exact method and header. Both Discovery documents are readable by every
registered Public Origin, because a browser client has to read them before it holds a code or a
token; the JWKS routes are not. The AdminWeb allow list does not apply to `/oauth2` or to the
Discovery documents; no Public Origin permits authorization, revoke, or logout. A token response is
readable for Code redemption and refresh rotation alike, and only after client authentication has
selected that application. Keep browser
credentials out of cookies and use HTTPS, PKCE, and a suitable script isolation policy.

Public Code refresh is an explicit per-application opt-in. It requires a 1–43200-second session
maximum age and `offline_access`; the family ends at the earliest of seven days or that application
maximum age. Use HTTPS,
isolate scripts, retain bearer tokens in memory for the shortest practical time, and clear them
on logout; high-privilege administration should prefer a confidential BFF. Rolling back to a
binary without `sha256-public:` family support requires affected Public clients to sign in again.
Already-issued self-contained JWTs remain valid until their own `exp`. Rolling back to a binary
without refresh CORS only removes the Origin header from refresh responses; issued tokens and
family state are unaffected and no data migration is needed.

A Public client's sign-out only clears its own page: it cannot revoke the refresh family or end the
SignaCore identity session, so the family stays valid until its bounded expiry and a new sign-in may
not prompt. On shared devices an administrator revokes the identity session, or the browser is
closed. The [Public SPA sample](../../samples/SignaCore.PublicSpa/README.md) shows the complete
registration order and these limits.

## Proxy trust boundary

Only the normal host activates ServiceMantle forwarding, once inside the shared pipeline and
before rate limiting/authentication. It preserves the previous ASP.NET Core trust defaults:
IPv6 loopback `::1` and IPv4 loopback network `127.0.0.0/8`, plus the explicitly configured proxy
addresses. Equivalent addresses are normalized and deduplicated; invalid input fails startup
with a fixed safe diagnostic, without echoing the supplied address. It processes one rightmost
hop of symmetric `X-Forwarded-For`/`X-Forwarded-Proto` headers. Missing or asymmetric headers are
ignored. `X-Forwarded-Host` remains disabled, so it cannot change the request Host.

Unconfigured remote peers cannot change the client IP or scheme. Operators must supply the real
container ingress address in `reverse_proxy.known_proxies`, rather than trusting every source or
assuming a container bridge is loopback. Validate external HTTPS, identity/management Cookie
security, discovery/redirect URLs, and IP budgets after deployment. Public issuer/redirect
configuration remains authoritative and is never derived from an untrusted forwarded Host.

Bootstrap/Setup have no activated application snapshot and continue their previous forwarding
behavior: they do not process these headers. Terminate/install through an appropriate protected
network; business proxy trust becomes active only after setup and restart into the normal host.
No setting key or database migration is added. A binary rollback restores the previous local
middleware and the same snapshot setting; do not run both middleware implementations together.

## Plain-HTTP deployments

Since [ADR 0008](../adr/0008-transport-security-is-a-deployment-decision.md) removed the code-level
transport policies, a plain-HTTP deployment works end-to-end in any environment name with zero
extra configuration: `http` and `https` redirect URIs, public base URLs, issuers, hosted-login
requests, and outbound callbacks (the `Callback:RequireHttps` default is now `false`) are accepted
equally, and the identity/CSRF cookie carriers follow the request scheme (`https` selects the
Secure prefixed carriers, plain `http` the neutral non-Secure carriers). The former
`security.hosted_login_http_test_origins` allowlist, its `Testing` environment gate, and the
`Security:AllowNonHttpsIssuer` opt-in are retired: their stored rows are ignored by every read,
updates naming them are rejected as unknown keys, and dropping the rows after an upgrade is
optional housekeeping. Confidentiality and integrity on a plain-HTTP link are the deployment's
responsibility — terminate TLS in front of the service for public deployments, and forward the
effective scheme (`X-Forwarded-Proto` with the trusted-proxy configuration) when you do. The SSRF
callback gates (`Callback:AllowedDomains`, `Callback:AllowPrivateAddresses`) are unchanged.

## Recovering legacy optional telemetry settings

An older deployment may contain unusable Loki or OTLP settings. Startup keeps those optional
sinks disabled with fixed warnings. Protected management reads remain available and redact all
sensitive values. A valid unrelated settings update preserves the untouched unusable group and its
protected values; it neither deletes them nor activates logging, telemetry, or login policy.

To locate the unusable groups, an authenticated administrator can call
`GET /management/v1/settings/diagnostics` (no query parameters). It reports the saved version's
unusable optional telemetry rules as closed `key` + `errorCode` pairs together with the saved
version and the running version this process activated at bootstrap — for example
`{ "version": 4, "runningVersion": 3, "issues": [ { "key": "loki.uri", "errorCode": "signacore.setting.https_required" } ] }`.
The issues describe the saved settings, not sink health or network reachability. A load, decrypt,
or critical failure answers the shared fixed 503 with no partial result. The admin console's
observability settings page shows the same panel with fixed English explanations, an explicit
saved-versus-running version pair, and the recovery actions below; older HTTP clients can use the
endpoint directly through the official API.

Explicitly changing any Loki group key requires a combination the strict rules accept: a valid
absolute `http` or `https` endpoint with usable Authorization (the scheme is a deployment
decision), or the explicit no-authentication opt-in (`loki.allow_no_authentication`) with any
stored `loki.authorization` deleted in the same batch — or deletion of the whole Loki group in
one batch with `value=null`. Repair OTLP with a valid absolute `http` or `https` endpoint or
delete `opentelemetry.otlp_endpoint`. Touching the explicit opt-in switch selects the whole Loki
group for the strict rules, exactly like the two legacy keys. The retired
`loki.allow_insecure_http` row is ignored by every read and rejected as an unknown key on
updates; dropping the stored row with `value=null` after upgrading is optional housekeeping.
An unchanged value included in a command still counts as a change to its group and must pass
strict validation. A definite
validation rejection (HTTP 400) keeps the fixed `management.request.invalid` error code and adds a
`validationErrors` array naming each rejected key with its fixed code, so a failed save can be
diagnosed per key without echoing any value. Use the observed `expectedVersion`, then restart to
activate the final configuration. The running-version header continues to describe the current
process until restart.

In the console, **Disable Loki** drafts the atomic disable — the whole Loki group (endpoint,
authorization, and the explicit opt-in switch) submitted as `null` in
the next save batch — and **Remove OTLP endpoint** drafts the same for the OTLP key. A normal
empty sensitive input still means "keep the current value", so nothing is deleted silently. Drafts
can be undone before saving and survive conflicts and rejections; restart after saving to
activate. Old UI or HTTP-only clients keep working: both ignore the new panel/field and can
perform the same repair or disable through the official settings API.

Core validation, root-key/decryption failures, and database failures remain closed; recovery never
enables an authentication mode implicitly — the opt-in defaults to `false` and changes only
through an explicit management update. See [Shared settings recovery](SharedSettings.md#legacy-optional-telemetry-recovery).
The opt-in key adds no schema change on either provider. Before restoring an older binary
that does not know it, atomically delete the key through this version's management interface
(or the whole Loki group) and leave a combination the older release accepts; an older release may
refuse to start on unknown persisted keys. Preserve the database and root key across the rollback.

## ServiceMantle 0.3.2 upgrade notes

The shared management session now follows the ServiceMantle.Web 0.3.2 defaults: the console's
session cookie is named `ServiceMantle.Management` (previously `__Host-ServiceMantle.Management`)
and its `Secure` attribute follows the request scheme (`SameAsRequest`, previously always
`Secure`). Existing management sessions end once at the upgrade — every administrator signs in
again on the first visit — and that one-time re-login is expected; nothing else about the session
changes. Deployments that need the previous transport posture terminate TLS at a reverse proxy in
front of the service. The Loki and OTLP endpoints accept plain `http` and `https` alike since the
same upgrade; treat transport security as a deployment decision there too.
