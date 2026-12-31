# refresh_tokens

Rotating, revocable refresh credentials bound to an account and application.

## Columns

- id (UUID, primary key)
- account_id
- token_value (versioned SHA-256 digest; the bearer token itself is never persisted)
- expires_at / created_at
- is_revoked
- app_id
- family_id (required root id, equal to id on a root)
- parent_id (null for roots, unique for children)
- identity_session_id (required reference to identity_sessions)
- scope (required canonical snapshot, up to 32 characters)
- auth_time (required original authentication time)
- consumed_at (set once on successful rotation)

## Invariants

Only the original application may rotate a member. The root and parent references are
restrictive. A consumed member remains replay evidence. Reuse revokes live descendants.
Cleanup removes expired families child first once retained authorization codes release the
root. The original authentication method and any SMS binding belong to the identity session.
See [RetireDirectGrants](../migrations.md#retiredirectgrants) for the storage transition.
