# ADR 0012 — Access token delegation

A confidential caller can act for an authenticated account at a single resource. A browser login, an access-token delegation, and a refresh-token exchange have independent lifetimes. ADR 0003 continues to control refresh exchange. Existing trust edges get a false delegation flag on PostgreSQL and SQLite.

## Activation

Manage delegation under the callback and proxy settings in the admin console. The
database holds a versioned switch and rule list. Restart to activate changes. Existing
deployments can supply the following legacy format for [one-time import](../development/SharedSettings.md#delegation-rules).

The deployment can opt in to this restricted profile. It requires HTTPS for the issuer and role callback. Other grants retain their existing transport configuration. Only the token endpoint implements this profile. It is deliberately absent from the default discovery list.

```json
{
  "Delegation": {
    "Enabled": true,
    "Rules": [{
      "Source": "partner", "Target": "resource-west", "Tenant": "org",
      "Role": "member", "Scopes": ["resource.read"],
      "RoleCallback": "https://roles.example.org/membership"
    }]
  }
}
```

* Use one entry per source and target. Bind the exact client IDs. Register a dedicated active per-application target. The caller must be active and confidential. Use a distinct target for each security domain. The callback belongs to the resource policy. When omitted, the registered target callback is used. The instance's existing callback URL and DNS restrictions apply. It receives a JSON POST with `user_id`. Only the configured role from the returned `roles` array is retained. Missing membership or an unavailable callback denies exchange.
* Review the existing directed trust from target to source. Creating a trust also enables the independent refresh exchange under ADR 0003. Keep the target secret away from calling applications. With an AdminSession, send PUT to `/api/admin/apps/{target}/exchange-trusts/{source}/delegation` with JSON boolean `true` to approve the existing edge. Send `false` to revoke. The change and its audit event commit together. Removing the edge removes both rights. Existing delegated tokens expire within five minutes.
* Use HTTP Basic with form-encoded client ID and secret at `POST /oauth2/token`. Send form fields `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token_type=urn:ietf:params:oauth:token-type:access_token`, `subject_token` and `audience`. The optional requested_token_type must also be an access token. The full form must fit the existing 16 KiB limit. Duplicate parameters, actor tokens, mixed authentication, and requested privilege overrides are rejected.
* The source must be a current RS256 at+jwt of this issuer, with a single matching audience, an exact client_id, an active account, and no act. The result includes the original sub, act.sub and client_id identifying the caller, tenant_id, role, scope, jti, iat, exp and a single target audience. No refresh token, login session or business context is created. Shorter source lifetime wins.
* Resource servers must validate the signed token, require the dedicated audience and bind the authenticated backend to act.sub. Do not log form bodies, callback bodies, or tokens. On rollback disable delegation, preserve the schema and maintain resource-side denials for issued credentials.

Run AccessTokenDelegationTests and both provider migration checks when changing this contract.
