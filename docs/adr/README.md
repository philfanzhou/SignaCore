# Architecture Decision Records

| ADR | Status | Decision |
| --- | --- | --- |
| [0001](./0001-multi-provider-persistence.md) | Amended by [0004](./0004-drop-mysql-support.md) | Use EF Core provider adapters per database, with one shared model and per-provider migrations |
| [0002](./0002-database-backed-configuration.md) | Accepted | Store global configuration in the business database, with a writable protected bootstrap file and web-based setup |
| [0003](./0003-cross-application-refresh-grant.md) | Accepted | Allow a refresh token to be exchanged across applications over an administered directed trust edge, minting per hop |
| [0004](./0004-drop-mysql-support.md) | Accepted | Withdraw MySQL/MariaDB support and move the stack to EF Core 10 |
| [0005](./0005-interactive-oidc-confidential-bff.md) | Amended by [0010](./0010-standards-conformant-oidc-and-generic-client-integration.md) | Add interactive OIDC in staged slices for pre-registered confidential BFF clients |
| [0006](./0006-hosted-login-localization-and-browser-sms.md) | Accepted | Localize the hosted login page and add browser SMS login with rate limits, auth-method-aware sessions, and per-application reuse checks |
| [0007](./0007-official-hosted-login-client-package.md) | Superseded by [0010](./0010-standards-conformant-oidc-and-generic-client-integration.md) | Define the original hosted-login client package and its release policy |
| [0008](./0008-transport-security-is-a-deployment-decision.md) | Accepted | Remove all code-level HTTPS transport policies on both the host and the client package: http and https are equal inputs, structural URI rules and cookie-scheme derivation remain |
| [0009](./0009-minimal-external-configuration.md) | Accepted | Keep the external configuration minimal (bootstrap file, first-install facts, listening port); per-instance variables only override, and external leftovers warn instead of failing startup |
| [0010](./0010-standards-conformant-oidc-and-generic-client-integration.md) | Accepted | Support standard OIDC clients and retire the hosted-login client package |
| [0011](./0011-offline-refresh-families-outlive-session-expiry.md) | Accepted | Let an offline refresh family outlive its identity session's idle and absolute expiry |
| [0012](./0012-access-token-delegation.md) | Accepted | Grant short-lived audience-bound delegation independently of refresh exchange |
| [0013](./0013-private-embedded-authentication.md) | Accepted | Permit private first-party interactions with independently approved handoff |
