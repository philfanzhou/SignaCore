# Token Issuance: Conventions

- Use the SignaCore root namespace and descriptive domain-oriented type names.
- Keep routes and JSON field names compatible with the existing API.
- Use UTC timestamps and Guid identifiers.
- Pass CancellationToken through every asynchronous boundary.
- Use structured logging with correlation identifiers; never log credentials or tokens.
- Return errors through the centralized API error format.
- Keep database access provider-neutral unless code is located in a provider-specific migration project.

## Same-origin browser session bootstrap

This optional extension requires HTTPS and a confidential gateway. Register each allowed source and destination pair in browser_session_trusts using the app_registrations row IDs as source_id and target_id. Delete a pair to withdraw permission. This gives no refresh exchange grant. Only enable for backends trusted to complete their own login checks. A source-bound session requires live trust for authorization, code redemption, refresh and UserInfo. Target authentication method and age policies still apply.

Send X-Browser-Session with value 1 on the gateway capabilities request. The same response header signals availability without changing the JSON schema. Before login set a random 32-byte hex proof cookie named __Host-sso-proof. For password or SMS only, optionally send createBrowserSession=true and browserChallenge (uppercase SHA-256 hex of the ASCII proof) on the JSON token endpoint. After application admission set the optional browserSessionTicket as __Host-sso-ticket for at most 60 seconds. Use Secure, HttpOnly, SameSite=Lax, path / and no Domain for both cookies. Never forward the ticket to JavaScript or logs.

From the issuer origin POST /oauth2/session/bootstrap with X-Browser-Session set to 1. Only a matching browser can redeem a ticket once. POST /oauth2/session/bootstrap/logout with the same header to end a linked session. A successful response is HTTP 204. The optional __Host-browser-context generation signals stale local sessions. It carries no identity. Change it to a pending generation during account transitions and notify same-origin tabs after completion. Restrict cookie forwarding at the edge. Do not share an origin with untrusted applications.
