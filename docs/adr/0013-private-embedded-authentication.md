# 0013. Private first-party authentication

Accepted. This supplements [0010](0010-standards-conformant-oidc-and-generic-client-integration.md) and [0011](0011-offline-refresh-families-outlive-session-expiry.md).

## Decision and trust boundary

A first-party confidential backend may collect a password or SMS code, complete an interaction and exchange the resulting single-use code. This is a private protocol. Discovery, public clients, hosted login and its exact redirect binding stay unchanged. Enabling it means trusting the application with user credentials. A malicious application could collect them regardless of the proof key. Use hosted login for other clients.

Deny the entire internal path on every public listener before deployment. Allow only approved workloads on a private, authenticated TLS route. Verify certificates, prohibit redirects and body logging, and do not forward browser headers. Use private discovery and JWKS while retaining the exact configured issuer. Client authentication supplements network controls. A path prefix alone provides no network isolation.

## Administration

1. Apply the additive PostgreSQL or SQLite migration before enabling the feature. It creates embedded_approvals, embedded_transactions and embedded_trusts. Existing registrations and grants remain unchanged.
2. Use an active Confidential registration with a secret, PerApplication audience and approved scopes. Enable interactive refresh and offline_access together if needed. Authorization code registration is independent.
3. Use an administrator session to PUT `/api/admin/apps/{appId}/embedded` with enabled, password and sms booleans, a short reason and the current version (null initially). GET the same resource for the policy. A new approval rotates the version. SMS also requires application admission and a configured provider. A stale version is rejected.
4. Only when needed, PUT a JSON boolean to `/api/admin/apps/{target}/embedded-trusts/{source}` to grant or remove a single directed handoff edge. Delegation and browser trust confer no such rights.
5. Enable `embedded.enabled` in shared settings and apply the running configuration through the normal restart process. The default is false. Use dedicated registrations during migration. All registrations reject direct credential grants, legacy refresh, old SMS delivery and browser bootstrap.

## HTTP contract

POST UTF-8 JSON under `/internal/embedded/v1/` using client_secret_basic. Never send a query, cookie, browser Origin, application header, mixed credentials, duplicate keys, or more than 16 KiB. All input fields are strings. Generate each random value independently from 32 random bytes encoded as unpadded base64url. S256 means SHA-256 over the ASCII string followed by unpadded base64url.

| Operation | Required fields | Success |
| --- | --- | --- |
| start | scope, nonce, code_challenge_method (S256), code_challenge, close_challenge | challenge with transaction, step, actions and expires_in |
| continue | transaction, step, action and its inputs | another challenge or authorized with interaction_code and expires_in |
| exchange | transaction, interaction_code, code_verifier | access_token, token_type, expires_in, scope, id_token and optional refresh_token |
| close | transaction, close_secret | idempotent 204, including when new interactions are disabled |
| handoffs/approve | request_ref, subject_token | ticket and expires_in |

Use S256 of the verifier and of close_secret for their respective challenges. Require openid. Supply username and password for password, phone for send_sms, and otp for verify_sms. The server binds the phone and delivery to the transaction. A failed attempt can return authentication_failed and a replacement step. Never reuse a step. The entire interaction lasts at most five minutes with five step reservations. The authorization code lasts at most sixty seconds. An expired or rejected exchange requires a fresh attempt. A correctly bound replay closes the grant. Concurrent use can revoke a successful response.

For handoff the target starts with additional action handoff. A trusted coordinator must bind the browser, source session and target attempt. The source submits the target transaction as request_ref and its own current access token as subject_token. The target continues with accept_handoff and ticket within thirty seconds. Only one hop is allowed. The target verifies the same subject and independently authorizes it. Closing the parent also closes derived grants.

## Client and operator responsibilities

Protect each local attempt with origin, CSRF and session checks. Persist a protected close job before exchange. Verify signatures, algorithms, types, issuer, audiences, expiry, client_id, nonce and subject/session continuity. Enforce required roles on login and refresh. Commit a fresh application session and transfer ownership of the job atomically. Keep tokens server-side. Use the usual /oauth2/token refresh_token form with the same client and serialize rotation. Close on cancellation, admission failure, logout, uncertain exchange or terminal refresh failure. Retry close durably. Access JWTs can remain valid until their own expiry.

One row transitions from challenge to exclusive grant. It stores digests for bearer capabilities and a credential version, never the password, OTP, verifier, raw code, bearer tokens or close secret. Cleanup removes expired attempts and retains issued mappings beyond the seven-day refresh window. The session and refresh-family stores remain authoritative. Audit records distinguish successful authentication from issuance.

## Rollout and rollback

This release retires direct grants for all clients. No flag restores them. Inventory consumers
before upgrading. Migrate browser clients to hosted Authorization Code with PKCE, and eligible
backends to the private flow. Replace cross-client refresh with explicitly authorized handoff.
There is no direct LDAP or WeChat grant replacement. Delay cutover for clients still using them.

* Verify that no consumer calls `/api/auth/token`, `/api/auth/revoke`, `/api/auth/sms-code`
  or `/oauth2/session/bootstrap` (including its logout action).
* Wait for outstanding noninteractive refresh grants and bootstrapped sessions to drain or
  obtain explicit authorization to revoke them. A historical refresh returns `invalid_grant`.
  Already issued access tokens retain their ordinary lifetime. Keep issuer and signing keys stable.
* Back up configuration and the database. Upgrade the whole issuer pool together. Verify
  Discovery, code redemption, embedded sign-in, rotation, replay rejection and logout.
* To roll back, isolate traffic, restore the preceding image and verify approvals before reopening.
  A rollback can restore retired routes. Preserve schema and revocation state. Never restore stale
  grants from backup as part of a routine rollback.

## Storage retirement

The follow-up [RetireDirectGrants migration](../database/migrations.md#retiredirectgrants)
ends the transition. It enforces the grant cutoff and removes the browser bootstrap stores.
All refresh paths require a session. Roll back the schema and image together as described
in that procedure. A prior binary alone cannot open the upgraded schema.
