# app_exchange_trusts

SignaCore owns directed access-token delegation registrations. Each row has a primary key
`id`, target `app_registration_id`, source `source_app_registration_id`, optional administrator
`approved_by`, `created_at` and `allow_delegation` (default false). The two application
references cascade on deletion. Each pair is unique and must have distinct endpoints.

Delegation requires explicit approval and matching policy under
[ADR 0012](../../adr/0012-access-token-delegation.md). This table cannot authorize refresh
token exchange or embedded session handoff. Manage it through the admin API.
