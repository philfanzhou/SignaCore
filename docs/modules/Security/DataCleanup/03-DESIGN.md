# Security Data Cleanup: Design

## Components

CleanupWorker, repository abstractions, and IdentityDbContext.

## Request flow

1. ASP.NET Core middleware assigns or propagates a correlation identifier.
2. The controller or hosted service validates its security context and input.
3. Domain services apply policy and coordinate repositories.
4. EF Core persists changes using the configured provider.
5. The caller receives a normalized response; failures pass through centralized exception handling.

## Interface

Primary interface: hosted background service.

## Persistence

Relevant tables: refresh_tokens, otps, and login_attempts. PostgreSQL migrations live in Database, while SQLite uses its provider-specific migration assembly.

## Batching

The worker runs every `IdentityConstants.CleanupIntervalHours` (1 h). Keyset-batched row deletion
is used by `RefreshTokenRepository.RemoveExpiredAndRevokedAsync` and
`LoginHistoryRepository.RemoveOlderThanAsync`: each batch deletes at most
`IdentityConstants.CleanupBatchSize` (1000) rows and one call runs at most
`IdentityConstants.CleanupMaxBatchesPerRound` (100) batches, so a round never holds one long
transaction over the whole retention window. `OtpRepository.RemoveInactiveAsync` and
`LoginAttemptRepository.RemoveExpiredAsync` are not batched: each deletes every matching row in a
single `ExecuteDeleteAsync` call.

Interactive refresh-family cleanup bounds each batch by `IdentityConstants.CleanupBatchSize` (1000)
family ids rather than rows. Each selected family is deleted child-first as a unit, so one batch
can delete more than 1000 rows; the loop still runs at most
`IdentityConstants.CleanupMaxBatchesPerRound` (100) batches per round.

## Design constraints

- Domain code does not depend on the web host.
- Controllers contain transport concerns, not persistence rules.
- Secrets are never included in diagnostic payloads.
- Async calls propagate CancellationToken.
- Provider-specific behavior must be covered by database contract tests.
