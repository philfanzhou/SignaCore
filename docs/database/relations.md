# Database Relationships

```text
accounts
  +-- password_credentials
  +-- user_logins --< app_sms_accesses >-- app_registrations
  |             --< app_wechat_accesses >-- app_registrations
  +-- ldap_credentials --< app_ldap_accesses >-- app_registrations
  +-- refresh_tokens (also bound to app_id and identity session; restrictive family_id/parent_id self-references and a restrictive identity_sessions reference)
  +-- login_histories
  +-- identity_sessions (browser identity authority; also restrictively references exactly one of password_credentials or an SMS user_logins row)
  +-- authorization_codes (also restrictively references identity_sessions, app_registrations, and the refresh_tokens family root)

app_registrations
  +-- otps
  +-- app_redirect_uris (interactive redirect and post-logout registrations)
  +-- authorization_requests (login continuations; restrictive reference, no cascade)
  +-- claims callback and login-policy settings
  +-- disabled-by-default interactive OIDC policy
  +-- app_exchange_trusts >-- app_registrations (directed: access-token delegation)

security_keys and login_attempts are security-owned supporting tables; audit_logs is a retained
legacy table (pre-switch history only, no longer written); shared-table action audits live in
service_audit_logs
```

Foreign keys are used where lifecycle ownership is explicit. Some external or historical identifiers, including refresh-token app IDs and audit targets, remain logical references to preserve history and avoid unsafe cascades.

The `app_redirect_uris` foreign key cascades on application deletion. Its unique index covers
application, redirect kind, and the stored canonical URI. Claims callbacks remain columns on
`app_registrations` and do not participate in this relationship.

The `authorization_requests` foreign key to `app_registrations` is restrictive and never cascades in
either direction: deleting an application with live continuation rows fails, and cleanup removes
rows only by retention. Nothing references `authorization_requests`, and the stored redirect URI is
a value snapshot rather than a foreign key to `app_redirect_uris`.

The `identity_sessions` foreign keys to `accounts`, `password_credentials`, and `user_logins` are
all restrictive and never cascade: deleting a referenced account, password credential, or SMS login
identity while session rows exist fails, and cleanup removes rows only by retention. A check
constraint requires exactly one authenticating reference, `password_credential_id` on a `Password`
row or `sms_user_login_id` on an `Sms` row. The `authorization_codes` foreign keys to
`app_registrations`, `accounts`, and `identity_sessions` follow the same `PS-23` rule. Its
`refresh_family_id` column was the single deferred `PS-23` exception: the family migration adds the
restrictive reference to the `refresh_tokens` family root and its lookup index after the legacy
backfill, and it is the one reference that migration both adds and (behind its downgrade gate)
removes. Cleanup removes rows only by retention: the authorization-code segment runs before the
session segment in the same round, and the session cleanup skips sessions still referenced by
retained code rows. Nothing references `authorization_codes`.

The `refresh_tokens` root, parent and identity session references are restrictive.
Each parent has at most one child. Cleanup removes whole expired families child first
after retained codes release the root. See [refresh_tokens](./tables/refresh_tokens.md).
