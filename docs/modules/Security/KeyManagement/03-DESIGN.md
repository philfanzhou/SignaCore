# Signing Key Management: Design

## Components

KeyManager, IMasterKeyProvider, IPrivateKeyProtector, AesGcmPrivateKeyProtector, and JwksMapper.

## Request flow

1. ASP.NET Core middleware assigns or propagates a correlation identifier.
2. The controller or hosted service validates its security context and input.
3. Domain services apply policy and coordinate repositories.
4. EF Core persists changes using the configured provider.
5. The caller receives a normalized response; failures pass through centralized exception handling.

## Interface

Primary interface: GET /.well-known/jwks, with /.well-known/jwks.json bound to the same handler.
RFC 7517 defines no path for the key set — a conforming client reads `jwks_uri` from discovery — but
the key set is fetched by hand at least as often, and every operator, probe and copied validator
snippet reaches for the `.json` form first. A 404 there is indistinguishable from "this service
publishes no keys", so both paths answer. The routes are declared in `WellKnownEndpoints`, and the
rate limiters treat them identically; the alias must never diverge into a second contract.

## Key ring refresh and publication

- The process keeps an in-memory snapshot of the public keys used for token validation and for
  JWKS. No private key is decrypted to serve JWKS, UserInfo or logout-hint validation.
- Signing calls `IKeyManager.EnsureSigningKeyAsync`, which reconciles with the database only when
  the snapshot is older than `IdentityConstants.KeyRefreshTtlSeconds` (60 s). An explicit
  `RefreshKeysAsync` always reconciles, so a caller that must adopt another instance's rotation
  does not wait for the TTL.
- A token whose `kid` is unknown triggers `ForceRefreshKeysAsync`, which performs at most one
  reconcile per `IdentityConstants.KeyForcedRefreshMinIntervalSeconds` (3 s); a token signed with a
  genuinely new key can be rejected by the not-yet-refreshed instance for up to that interval.
- The JWKS response calls `SyncActiveKeyAsync` first, so a key rotated by another instance is
  published at once while an unchanged ring costs one active-key lookup. The response carries a
  strong `ETag` and `Cache-Control: public, max-age=60`, answers a matching `If-None-Match` with
  `304`, and the JWKS rate limit is partitioned per client IP (60 requests per minute each).

## Persistence

Relevant tables: security_keys. PostgreSQL migrations live in Database, while SQLite uses its provider-specific migration assembly.

## Design constraints

- Domain code does not depend on the web host.
- Controllers contain transport concerns, not persistence rules.
- Secrets are never included in diagnostic payloads.
- Async calls propagate CancellationToken.
- Provider-specific behavior must be covered by database contract tests.
