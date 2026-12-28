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

The worker runs every `IdentityConstants.CleanupIntervalHours` (1 h). Each repository cleanup call
deletes in keyset batches of `IdentityConstants.CleanupBatchSize` (1000) rows, at most
`IdentityConstants.CleanupMaxBatchesPerRound` (100) batches per round, so a round never holds one
long transaction over the whole retention window.

## Design constraints

- Domain code does not depend on the web host.
- Controllers contain transport concerns, not persistence rules.
- Secrets are never included in diagnostic payloads.
- Async calls propagate CancellationToken.
- Provider-specific behavior must be covered by database contract tests.
