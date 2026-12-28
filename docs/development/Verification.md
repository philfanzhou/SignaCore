# Verification

## Fast checks

```bash
dotnet build SignaCore.slnx --configuration Release
dotnet test tests/SignaCore.Tests/SignaCore.Tests.csproj --configuration Release
npm --prefix src/SignaCore.Admin ci
npm --prefix src/SignaCore.Admin audit --audit-level=high
npm --prefix src/SignaCore.Admin run test:coverage
npm --prefix src/SignaCore.Admin run build
```

The Public SPA sample has no npm dependencies. Its client and development-server tests run with
Node's built-in runner, and CI runs them in the `Public SPA sample tests` step of `Frontend and static checks`:

```bash
node --test 'samples/SignaCore.PublicSpa/test/*.test.mjs'
```

## Integration and database contracts

```bash
dotnet test tests/SignaCore.IntegrationTests/SignaCore.IntegrationTests.csproj --configuration Release
```

In CI, the `integration_tests` matrix restores and builds the integration test project in each of
six concurrent jobs, then runs one `dotnet test --no-build` shard per job. Each shard is filtered
to a subset of test classes balanced by the recorded per-class durations in
[`integration-test-weights.json`](../../.github/scripts/integration-test-weights.json) and writes
its own TRX and Cobertura report under `reports/integration-shard-N/`. The weights keep long
classes such as `OidcMultiInstanceAcceptanceTests` from concentrating wall time in one shard;
classes without a recorded weight fall back to a fixed per-test estimate. Refresh the weights from
a passing main CI run when test classes are added, removed or materially changed. Separate
processes isolate the process-wide SQLite pool clear without changing the test collection,
assertions or semantics. The Node standard-library runner
[`run_integration_shards.mjs`](../../.github/scripts/run_integration_shards.mjs) discovers the test
classes from the built test project and runs either all shards or the single `--shard N` requested
by the matrix job; the `build-test` aggregation job downloads the shard artifacts and
[`verify_integration_shards.mjs`](../../.github/scripts/verify_integration_shards.mjs) checks that
every shard produced a passing TRX and coverage file, that no test name is duplicated across
shards, and that the summed total/executed/skipped counts match the checked-in baseline
(1572/1332/240). Any change to that inventory must update the baseline in the same PR after
reviewing why it changed. Run the synthetic self-tests with:

```bash
node --test .github/scripts/test_integration_shards.test.mjs
node --test .github/scripts/test_database_contract_shards.test.mjs
```

Server database contract tests use environment-supplied connection strings. CI runs the supported
provider matrix and uploads test results. Every job that sets up the .NET SDK enables
`actions/setup-dotnet` NuGet caching; the cache key hashes `Directory.Packages.props`,
`global.json` and `**/*.csproj`.

### Required OIDC matrix result gate

The `Database Contract Matrix` check runs for pull requests targeting `main` and pushes to `main`,
in parallel with `Build & Test`. `Protect main` requires this exact check name, and release
publishing still waits for both jobs. It is an aggregation gate over six parallel
`Database contract shard N` jobs; each shard job has a **20-minute hard timeout**, enables
PostgreSQL contracts with `RUN_SIGNACORE_DATABASE_CONTRACTS=true`, and runs one shard through
[`run_database_contract_shards.mjs`](../../.github/scripts/run_database_contract_shards.mjs). The
script keeps the historical selection filter — `DatabaseContractTests` plus the
installation-adoption, migration-gate and key-ring contract tests — discovers the built test
project, and balances selected test units across the six `reports/database-contract-shard-N/`
report directories using the recorded class and method durations in
[`database-contract-shard-weights.json`](../../.github/scripts/database-contract-shard-weights.json).
Classes listed under `splitClasses` in that file become method-level units so a long class cannot
set the wall time of one shard; classes or methods without a recorded weight fall back to a
per-test estimate. Refresh the weights from a passing main CI run when tests are added, removed or
materially changed. A fully selected class uses a class filter; a partially selected class uses
one method filter per selected method. Before execution each shard verifies its filter against
the discovered inventory.

The aggregation job downloads the six shard artifacts and runs the Python standard-library
[result validator](../../.github/scripts/verify_oidc_matrix.py) with `--shards 6`. The validator
requires exactly one readable `signacore-database-contracts.trx` report in each
`reports/database-contract-shard-N/` directory and no other reports under `reports/`. It checks
result/definition correspondence, unique result IDs, successful run summaries and consistent
execution counters for every shard, rejects duplicate test names across shards, and merges the
results before checking the OIDC inventory. Every reported test must pass. Missing, duplicate,
malformed or incomplete reports fail the job. Without `--shards` the validator keeps the
single-report `reports/` mode used by local verification.

The merged report must also contain exactly the checked-in
[OIDC case inventory](../../.github/scripts/oidc-matrix-cases.json), including theory arguments:

| Test class | Expected passed cases |
| --- | ---: |
| `OidcAttackRateLimitDatabaseContractTests` | 33 |
| `OidcSensitiveCanaryMatrixDatabaseContractTests` | 13 |
| `OidcNamedRevocationDatabaseContractTests` | 5 |

Missing classes/cases, unexpected or repeated cases, skipped/not-executed cases and failures cannot
produce a successful gate. Update the inventory in the same PR as any intentional change to these
tests, after reviewing the changed cases; do not lower expectations just to make a failed run pass.
Validator diagnostics contain only known class names, counts and fixed statuses, never report test
output, case arguments, exception details or Canary values.

Run the synthetic positive/negative acceptance tests without containers:

```bash
python3 -m unittest discover -s .github/scripts -p 'test_verify_oidc_matrix.py' -v
python3 .github/scripts/verify_oidc_matrix.py reports
python3 .github/scripts/verify_oidc_matrix.py reports --shards 6
```

CI runs these self-tests in the `Frontend and static checks` job. The validator runs after a test
failure as well as after success, but does not run on cancellation. The existing `if: always()`
artifact upload preserves available reports for diagnosis; it cannot turn a failed or cancelled
job into success.
Only synthetic test data belongs in uploaded reports; never include live credentials or tokens.

There are **zero automatic retries of test assertion failures**. Diagnose the first failed run and
retain its evidence before any manual rerun. `docker-pull.sh` bounds each attempt with
`DOCKER_PULL_TIMEOUT` (180 seconds by default) and permits at most three pull attempts only for
recognized transient registry/network failures or timeouts; it does not retry tests. Runner, registry
and PostgreSQL availability are outside the result gate's guarantee. For a gate change, record the
actual PR job duration and inspect its uploaded TRX, then repeat that verification on the post-merge
`main` run. Historical green runs and local self-tests do not replace those CI acceptance results.

## Container smoke test

After starting the container, verify:

```bash
curl --fail http://localhost:5002/health/live
curl --fail http://localhost:5002/api/bootstrap/status
```

With an empty configuration directory, the service reports `"status":"required"`, serves
`/bootstrap`, keeps readiness false, and returns `503 bootstrap_configuration_required` from normal
APIs. Confirm a wrong/expired code and invalid database target do not create the file. Complete the
protected bootstrap form and verify the resulting JSON has only `Database` and inline `MasterKey`,
with mode `0600`.

After restart, a new empty database reports `"status":"pending"` from `/management/v1/setup`, serves
`/setup`, and exposes no identity endpoint: reads of other APIs are `404`, and writes are the
shared phase gate's `503 service.phase.unavailable`. Complete setup with the one-time code from the
container log by posting
`{"code":"...","input":{"publicBaseUrl":...,"jwtAudience":...,
"username":...,"password":...}}` with the `X-ServiceMantle-Request: 1` header; a wrong code is
answered `401`, success is `204`, and a replay against the restarted host is `409`. Wait for the
container to restart, then verify the normal surface:

```bash
curl --fail http://localhost:5002/health/ready
curl --fail http://localhost:5002/health
curl --fail http://localhost:5002/.well-known/openid-configuration
curl --fail http://localhost:5002/.well-known/jwks
curl --fail http://localhost:5002/.well-known/jwks.json
curl --fail -H "X-Admin-AppId: $SCRAPER_APP_ID" -H "X-Admin-AppSecret: $SCRAPER_APP_SECRET" \
  http://localhost:5002/metrics
```

Issue a token with a test application, confirm `iss` matches the configured HTTPS issuer and
`aud=SignaCore.Services` (or the application's per-application audience), verify its RS256 signature
from JWKS, exercise refresh rotation, and confirm migration history in the selected database.

CI runs the full integration project, verifies refresh rotation/replay rejection and digest-only
storage against the containerized PostgreSQL smoke deployment, blocks high/critical fixed container
vulnerabilities, uploads an SPDX JSON SBOM, and runs CodeQL for C# and JavaScript/TypeScript
(excluding `cs/web/cookie-secure-not-set` through `.github/codeql/codeql-config.yml`, because the
plain-HTTP profile omits Secure on purpose and integration tests check the HTTPS Secure policy). Unit
test coverage is collected with Microsoft Testing Platform after excluding generated migrations and
test assemblies; CI enforces a 45% line and branch baseline. The frontend coverage command enforces
its own checked-in baseline in `vitest.config.ts`.

## Rename audit

```bash
rg -i 'former-product-token' . --hidden -g '!**/.git/**' -g '!**/bin/**' -g '!**/obj/**'
```

Also inspect artifact names, container metadata, log labels, dashboards, Consul registrations, and downstream issuer/audience configuration.

## Configuration audit

Startup logs any deployment-provided value for a database-backed setting, and any `Database` section
outside the bootstrap file, as an ignored legacy override. A clean deployment produces neither
warning.
