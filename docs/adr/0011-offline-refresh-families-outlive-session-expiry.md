# Offline Refresh Families Outlive Session Expiry

- Status: Accepted
- Date: 2026-12-12
- Decision owners: SignaCore maintainers
- Amends: [ADR 0005](./0005-interactive-oidc-confidential-bff.md), [ADR 0010](./0010-standards-conformant-oidc-and-generic-client-integration.md)

## Context at adoption

An interactive refresh family was usable only while its identity session was usable. The session
has a 30-minute sliding idle window and a 12-hour absolute limit, and only a successful browser
authorization request advances the idle window; refresh, UserInfo, and logout preparation never
do. A refresh therefore failed with `invalid_grant` 30 minutes after sign-in for any client that
renews tokens without sending the browser back through the authorization endpoint — which is the
normal shape of a single-page application and of a back-end that renews on its own.

Two facts made that binding unnecessary for safety:

1. Every security-relevant event already revokes families explicitly, independently of session
   expiry: logout (`OidcLogoutCompletion` revokes by session), administrative session revocation,
   self-service password change, account deactivation, application deactivation, and turning the
   refresh capability off. A missing session row also fails closed.
2. `offline_access` already gates refresh-token issuance, but it did not carry its standard
   meaning: the issued family was still bound to the browser session's lifetime.

Mainstream providers do not bind refresh to a short idle session. Keycloak bumps the SSO session
idle timer on every refresh; Zitadel, Ory Hydra, authentik, Logto, and `node-oidc-provider` never
treat a token refresh as session activity, and none of them let a 30-minute idle window end a
refresh token. Where a provider keeps a session binding at all, `offline_access` is the switch
that removes it.

## Decision

1. **An interactive refresh family outlives its identity session's idle and absolute expiry.**
   Refresh still never slides the session, and it still never revives a revoked or missing
   session row.
2. **What still ends a family** is unchanged apart from the time-based session states: an
   explicitly revoked session, a missing session row, the application's session max-age, the
   family deadline, scope removal, the SMS admission predicate of an `Sms` session, detected
   reuse, and an inactive account or application.
3. **A Public family's deadline no longer takes the session's absolute expiry into account.** It
   stays the minimum of the family cap and the application's session max-age, which every Public
   client that enables refresh must set (at most 12 hours).
4. **`offline_access` now carries its standard meaning:** a refresh family that is not bound to
   the browser session's lifetime.

## Consequences

- **Compatibility:** no schema change, no configuration change, no new endpoint, and no change to
  any published route, claim, or Discovery field. Families issued before this decision follow the
  new rule at their next refresh.
- **Behavior change:** a client that relied on the 30-minute idle bound to cut refresh off must
  now use an explicit revocation — logout, or `/oauth2/revoke` for a Confidential client — or the
  application's session max-age.
- **Security:** a stolen refresh token stays usable until an explicit revocation or the family
  deadline. The deadline is 7 days for a Confidential family; a Public family is additionally
  bounded by the application's session max-age, which cannot exceed 12 hours. Single-use rotation
  with reuse detection revoking every live descendant is unchanged, and a Confidential client can
  still revoke through `/oauth2/revoke`.
- **Rollback:** revert the two production changes in `InteractiveRefreshRotation` and
  `AuthorizationCodeRedemption`. No data migration is involved.
- **Retention:** a session row is retained while any interactive family member still references
  it, so a time-expired session can now stay up to seven days instead of being removed one day
  after its deadline. The existing cleanup predicate already enforces this; only the duration
  changes.
- **Residual windows this widens:** two cut-offs that used to arrive with the session's time-based
  expiry now depend on an explicit action.
  - An administrative password reset deliberately keeps existing sessions and tokens
    (`docs/modules/Admin/UserManagement/02-SPEC.md`). A family issued before such a reset can now
    stay usable until its own deadline — seven days for a Confidential family, the application
    session max-age for a Public one — unless the account is disabled or the session is revoked.
  - Logout revokes the families bound to the session being ended. A family bound to an older,
    time-expired session is not ended by signing in again or by logging out of a newer session; it
    ends with a password change, account deactivation, administrative session revocation,
    application deactivation, refresh capability off, or `/oauth2/revoke` from a Confidential
    client.
- **Public family deadline:** removing the session absolute expiry term changes no stored value.
  `auth_time` is immutable, the session absolute expiry is `auth_time + 12 hours`, and a Public
  session max-age cannot exceed 12 hours, so the removed term was never the minimum.

## Alternatives considered

- **Keep the binding and have clients re-authorize silently on a timer.** This is the pattern the
  hosted-login documentation already recommends, and it stays valid. It was rejected as the only
  answer because it pushes a 30-minute ceiling onto every integrating client and leaves a
  back-end that renews without a browser equally stuck.
- **Treat a refresh as session activity (Keycloak's behavior).** Rejected: any client refreshing
  in the background then makes the idle timeout unreachable, which removes the control instead of
  fixing the mismatch.
- **Add a configuration switch or per-client family lifetime.** Rejected for now: new business
  configuration has to live in the shared settings aggregate, which also touches the definition
  table, its entry-by-entry mapping tests, the legacy import completeness check, and the admin
  console. The behavior change is a two-line revert, so a switch buys little.
