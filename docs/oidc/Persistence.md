# Interactive Persistence and Family Migration

> Historical design. [RetireDirectGrants](../database/migrations.md#retiredirectgrants)
> supersedes the singleton backfill and rollback guidance below. The
> [current schema](../database/tables/refresh_tokens.md) requires session-bound families.

**Original target design.** Read the [directory boundary](./README.md), the
[canonical model](./CanonicalSemanticModel.md), and
[interactive refresh families](./RefreshTokens.md) first.

Canonical `PS-01` through `PS-24` own artifact relationships. This document projects only the
refresh-family additions and migration procedure needed by #97; it does not redefine the schemas
owned by authorization, session, logout, or client-policy implementation tasks.

## Current table and additive columns

The existing `refresh_tokens` table and every current column remain in place. In particular,
`token_value` stays the versioned one-way digest, `created_at`/`expires_at` stay the issued/expiry
facts, `is_revoked` stays explicit named-token revocation state, and the account, application,
LDAP/SMS/WeChat, and `source_app_id` bindings keep their current meanings.

The existing 256-character `token_value` column also holds `sha256-public:` followed by 64
lowercase hex digits (78 characters) for a new Public family. Existing Confidential, legacy, and
historical Public families retain `sha256:`. Lookup checks both exact digests; a duplicate bearer
under both prefixes fails closed. No migration or index change is needed. A binary rolled back to
the old digest reader cannot find a new Public bearer; already issued JWTs retain their own `exp`.
Keep Public Code issuance disabled during such a rollback.

#97 adds these columns symmetrically:

| Column | Shape | Relationship |
| --- | --- | --- |
| `family_id` | UUID, ultimately non-null | Root stores its own `id`; every interactive descendant stores that root id; every legacy row is a singleton root |
| `parent_id` | UUID, nullable | Immediate interactive parent; null for every root and every legacy row |
| `identity_session_id` | UUID, nullable | Non-null only for interactive members; restrictive reference to the `PS-04` session authority |
| `scope` | ASCII string(32), nullable | Canonical interactive family snapshot, byte-for-byte copied from the authorization-code snapshot, so it shares the `MaxOidcAllowedScopesLength` length unit of `authorization_codes.scope` and `authorization_requests.scope` (the canonical form is at most 29 characters); null for legacy rows |
| `auth_time` | UTC instant, nullable | Original interactive session authentication time; copied unchanged to descendants; null for legacy rows |
| `consumed_at` | UTC instant, nullable | Successful interactive rotation fact; null for live/revoked interactive members and always null for legacy rows |

`is_revoked` and `consumed_at` are intentionally separate. A consumed member proves reuse; an
explicitly revoked or expired member does not. Revocation causes are closed audit/state outcomes
committed by the canonical event owner, not unbounded text copied from an input.

## Keys, indexes, and integrity

The migration retains the unique digest index and adds:

- a restrictive self-reference from `family_id` to the root `id`;
- a restrictive self-reference from `parent_id` to the immediate parent;
- a restrictive session reference from `identity_session_id`;
- one unique nullable index on `parent_id`, so an interactive parent has at most one child;
- lookup indexes on `family_id` and `identity_session_id` for family/session revocation;
- the restrictive nullable authorization-code `refresh_family_id` reference to a root created and
  linked by the same `EV-21` transaction.

That last reference is the single deferred one named by `PS-23`: #50 creates the nullable
`refresh_family_id` column with the authorization-code table, but no family root shape exists until
this migration, so the reference itself is added here. It is added last, after the backfill, and
both providers add it the same way. Every other authorization-code reference, including the non-null
restrictive session reference of `PS-05`, is created with that table by #50 and is not part of this
migration. The asymmetry cost of deferring is the reason `PS-23` defers nothing else: PostgreSQL adds
a reference to a populated table in place, while SQLite has to rebuild and copy that table, so the
two histories stop sharing one statement shape and the rebuild has to preserve every retained code
row. That cost is accepted only here, where the referenced root cannot exist earlier, and it is
bounded because `refresh_family_id` stays null until the redemption slice (#294) writes the
first interactive root.

No relationship cascades on delete. Cleanup must prove that code, session, root, parent, and
descendant references are no longer needed before deleting them. Account/application values keep
their established logical bindings; this migration does not retrofit unrelated current foreign
keys or rename/retype current columns.

Database checks require either a complete legacy marker (session, scope, auth time, and consumption
all null) or a complete interactive marker (session, scope, and auth time all non-null). Only an
interactive row may have `parent_id` or `consumed_at`. Domain writes additionally require a child,
parent, and root to have identical account/application/session/scope/auth-time values and require
the parent to belong to the named root. PostgreSQL/SQLite database-contract tests execute corrupt
raw inserts and repository writes to prove these invariants fail closed.

## Upgrade and backfill

The provider-specific Up migrations perform the same ordered operation:

1. Add the six columns as nullable without changing a current default or token value.
2. Set `family_id=id` for every existing row in one bounded provider-appropriate update. Leave
   `parent_id`, `identity_session_id`, `scope`, `auth_time`, and `consumed_at` null and preserve
   `is_revoked`, digest, expiry, admission bindings, application, and `source_app_id` byte-for-byte.
3. Make `family_id` non-null, add checks, restrictive references, and indexes only after the
   backfill succeeds.
4. Add the code-to-root reference only after every existing token has a traceable root.

The migration never decodes, hashes again, prints, or selects a raw token into application memory;
the backfill and the downgrade gate read and write only id and marker columns. A stored
`token_value` keeps its bytes whatever its representation: the one-time startup plaintext-to-digest
conversion no longer exists, and a deployment older than the minimum supported upgrade version
clears `refresh_tokens` before upgrading (see Deployment's "Minimum supported upgrade version").
Family backfill is independent of token representation.

New legacy issue/rotation/exchange writes must set `family_id=id` and keep every interactive marker
null. New interactive roots set `family_id=id`, session/scope/auth-time, and no parent; rotation
copies the root/bindings/deadline and sets the immediate parent. A partially upgraded writer is not
allowed: capability remains disabled until the code and both migration histories agree.

## Provider symmetry and concurrency contracts

PostgreSQL uses `uuid` and `timestamp with time zone`; SQLite uses the repository's existing GUID and
UTC-instant conversions. Names, nullability, maximum lengths, checks, unique relationships, delete
behavior, backfill values, and model snapshots are otherwise symmetric. Migrations are generated
against their own factories and never copied between providers.

Migration contract tests start from each provider's immediately previous history, seed live,
expired, revoked, digest-protected, plaintext-upgrade, and cross-application legacy rows, apply Up,
and compare every preserved value plus the singleton-root markers. Fresh-database tests compare the
final model shape. Down/Up round trips are tested only under the rollback gate below.

Runtime provider tests cover:

- two independent codes creating two distinct roots for one session/application;
- one parent allowing exactly one child;
- PostgreSQL multi-instance and SQLite single-instance double rotation (`SC-14`);
- execution-strategy failure before write, during insert/audit, and with ambiguous commit
  acknowledgement;
- family/session/code restrictive deletion and child-first whole-family cleanup;
- legacy same-app rotation and cross-app mint producing new singleton roots with unchanged wire
  results.

Every explicit transaction uses one captured UTC time and runs inside the provider execution
strategy (`PS-22`). Stable attempt identifiers and digests make retry verification idempotent; a
retry never regenerates externally different token bytes after a possibly successful commit.

## Retention and cleanup

Interactive consumed ancestors remain until the whole family can be removed, because deleting one
would turn a proved reuse into a missing token. Cleanup removes no individual root/ancestor while a
descendant, retained authorization code, or session relationship still references it. It removes a
family as one child-first unit only after all members are beyond their usable deadline, no retained
code needs its root link, and the canonical session/code retention rules permit deletion.

Legacy singleton cleanup preserves the current expired-or-revoked behavior and touches only legacy
rows: the cleanup statement excludes rows with an identity session. The self-reference is handled
within the same cleanup unit and does not make current rows immortal — deleting self-referencing
singleton rows in one statement succeeds on both providers (measured). Whole-family single-statement
deletion under `ON DELETE RESTRICT` is provider-asymmetric — it fails on SQLite with a foreign-key
error while PostgreSQL removes mutually referencing rows in one statement (measured) — so the
child-first interactive family cleanup above is the only admissible family deletion path, and it
belongs to the family write API (delivered by #294; rotation joins with #98), not to the legacy
statement. Cleanup cancellation or failure
rolls back the unit and never nulls a relationship to force deletion.

## Browser SMS additions

#443 added the storage for browser SMS login (`AC-15`) as the `AddBrowserSmsLoginStorage`
migration, one per provider, with the same shape in both histories. It projects `PS-03`, `PS-04`,
and `PS-24` and does not redefine them. The schema below is current; the send route (#444) writes
the count and the `oidc-sms-code` buckets, and SMS login (#445) writes `Sms` sessions:

| Change | Shape | Rollback (`Down`) precondition |
| --- | --- | --- |
| `authorization_requests.sms_code_send_count` | Non-null integer, database default 0, CHECK `CK_authorization_requests_sms_code_send_count` (`>= 0`); existing continuations start at 0. Only the `PS-03` conditional update of the send route writes it | None: no other artifact reads the count, and continuations live for 10 minutes |
| `identity_sessions.sms_user_login_id` and the auth-method CHECK | Nullable restrictive, indexed reference to `user_logins`; `password_credential_id` becomes nullable; `CK_identity_sessions_auth_method_reference` requires exactly the reference that matches `auth_method` (`Password` or `Sms`). Existing rows already satisfy it as `Password` rows. SQLite rebuilds the table and preserves every row, index, and child reference | No `Sms` session row remains; `Down` fails closed otherwise, because an old binary cannot read or revoke such a row correctly |
| `oidc_rate_limit_buckets` policy CHECK | Adds `oidc-sms-code`; `OidcRateLimitBudgets` gains the same name with a fixed budget of 20 per 60-second window. The host registers the policy only on the send route (#444) | No `oidc-sms-code` bucket row remains |

`IIdentitySessionStore.CreateSmsAsync` creates an `Sms` session after proving the SMS login
identity exists, is an SMS identity, and belongs to the account; its only production caller is the
`EV-36` transaction of #445, which flushes any `AutoProvision` account, identity, and admission rows
it staged in the same transaction before the call. A concurrent provisioning of the same phone is
decided by the existing unique indexes on `user_logins (provider_name_normalized, provider_user_id)`
and `app_sms_accesses (app_registration_id, user_login_id)` on both providers; no schema change is
involved. Deleting a `user_logins` SMS identity that a session still references fails under the
restrictive reference, exactly like a referenced Password credential.

PostgreSQL applies the upgrade as in-place `ALTER` statements in one transaction, so a failed or
cancelled upgrade leaves nothing behind, and an older binary keeps inserting continuations and
Password sessions during a rolling upgrade (the count column has a database default). SQLite
rebuilds `identity_sessions`, `authorization_requests`, and `oidc_rate_limit_buckets` across
several transactions, so a crash between them is not atomic, and the physical column order changes;
back up the file first.

`Down` checks both preconditions first, in one statement per provider (a PostgreSQL `DO` block, a
SQLite temp-table `CHECK`), and changes nothing when either fails. Behind the gate it restores the
previous schema exactly, returning `password_credential_id` to non-null without any backfill or
column default. Rolling back to a binary older than #453 while `Sms` sessions exist is equally
unsupported: revoke them or wait for their 12-hour absolute expiry and retention before
downgrading. Rolling back only #445 keeps the #453 rechecks, so existing `Sms` sessions stay
governed by `EV-38` and expire normally while the page stops offering SMS login.

## Deployment and rollback gate

#97 is an additive storage-only deployment. It backfills legacy rows but creates no interactive
family, leaves every current grant enabled, keeps `offline_access` absent from metadata, and can be
rolled back while no interactive marker exists (`AC-11`). The Down migration drops only the added
references, indexes, checks, and columns after verifying that condition.

After the redemption slice (#294) has issued an interactive root, an in-place binary or schema
downgrade is unsafe: an old
binary would see the same bearer row without understanding session, scope, consumption, or reuse and
could reinterpret it as legacy. Downgrade therefore fails closed while any interactive marker or
retained code-to-root link exists. Operators must first disable interactive refresh issuance,
revoke/drain interactive families, wait for required code/family retention, verify zero interactive
rows/references on both provider contracts, and only then run Down. Rolling the application binary
back while leaving such rows in a newer database is equally unsupported and must be blocked by the
capability/schema startup gate.

No migration rewrites an earlier history. #97 updates the PostgreSQL and SQLite model snapshots and
the public database table/migration documentation when it implements this design. This target
document changes neither history nor runtime behavior (`AC-14`).
