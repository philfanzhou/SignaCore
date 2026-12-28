namespace SignaCore.Database;

public static class IdentityConstants
{
    public const int BCryptWorkFactor = 11;

    public const int MaxFailedLoginAttempts = 5;
    public const int LoginLockoutMinutes = 15;

    public const int CallbackTimeoutSeconds = 2;

    public const int KeyRotationDays = 30;

    /// <summary>
    /// Freshness TTL of the in-memory signing/validation key snapshot. A token signature or JWKS
    /// read within this window never queries the database; the value is far below the minimum
    /// key-retirement overlap (half of <see cref="KeyRotationDays"/>) and the 2-hour default token
    /// lifetime, so a rotation performed by another instance is adopted within one minute and a
    /// token signed by the previous key stays verifiable for the whole overlap.
    /// </summary>
    public const int KeyRefreshTtlSeconds = 60;

    /// <summary>
    /// Minimum interval between two forced key-ring refreshes triggered by unknown JWT
    /// <c>kid</c> values. Repeated forced refreshes inside this window return immediately without
    /// querying the database, so a flood of crafted tokens cannot turn token validation into a
    /// per-request database read and private-key decryption.
    /// </summary>
    public const int KeyForcedRefreshMinIntervalSeconds = 3;

    // HKDF derivation parameters. Each name states which position it occupies in
    // HKDF.DeriveKey(hash, ikm, len, salt, info) — the one that used to be called MasterKeyInfo is
    // in fact passed in the salt position.
    // These literals take part in key derivation. Changing a value makes stored RSA private keys
    // undecryptable, so they may be renamed but their values must never change.
    public const string MasterKeyHkdfSalt = "SignaCore.KeyProtection";
    public const string MasterKeyHkdfInfo = "RSA-Private-Key-Encryption";
    public const string PrivateKeyHkdfInfo = "RSA-Private-Key-Encrypt";

    public const int CleanupIntervalHours = 1;

    /// <summary>
    /// The upper bound of rows one keyset-batched cleanup delete removes, and of family ids one
    /// interactive refresh-family cleanup batch processes.
    /// </summary>
    public const int CleanupBatchSize = 1000;

    /// <summary>The upper bound of cleanup batches one repository cleanup call runs per round.</summary>
    public const int CleanupMaxBatchesPerRound = 100;

    public const string GrantTypePassword = "password";
    public const string GrantTypeSms = "sms";
    public const string GrantTypeWechat = "wechat_code";
    public const string GrantTypeRefreshToken = "refresh_token";
    public const string GrantTypeLdap = "ldap";

    public const string AuthMethodPassword = "Password";
    public const string AuthMethodSms = "Sms";
    public const string AuthMethodWechat = "WeChat";
    public const string AuthMethodRefreshToken = "RefreshToken";
    public const string AuthMethodLdap = "LDAP";

    public const string ClaimPermission = "Permission";
    public const string ClaimAuthMethod = "auth_method";
    public const string ClaimClientId = "client_id";

    // Issued JWTs always use the standard short names, never .NET's long ClaimTypes.* URIs.
    // JwtTokenService builds the JwtPayload directly instead of going through
    // JwtSecurityTokenHandler.CreateToken, so no outbound short-name mapping happens — a claim
    // reaches the token exactly as it is written here.
    // The long URIs are only transparent to .NET consumers with MapInboundClaims enabled; a
    // non-.NET consumer would trip over them.
    public const string ClaimSubject = "sub";
    public const string ClaimName = "name";
    public const string ClaimRole = "role";
    public const string BootstrapAdministratorRole = "admin";
    public const string ClaimNickname = "nickname";

    public const int MaxUsernameLength = 100;
    public const int MaxPasswordHashLength = 256;
    public const int MaxAppIdLength = 100;
    public const int MaxCallbackUrlLength = 500;
    public const int MaxOidcRedirectUriLength = 500;
    public const int MaxOidcCanonicalRedirectUriLength = MaxOidcRedirectUriLength + 1;
    public const int MaxOidcRedirectUrisPerKind = 10;
    public const int MaxOidcCanonicalOriginLength = 500;
    public const int MaxOidcAllowedOrigins = 10;
    public const int MaxOidcAllowedScopesLength = 32;
    public const int MaxOidcAuthorizationStateLength = 2048;
    public const int MaxOidcAuthorizationNonceLength = 1024;
    public const int MaxOidcCodeChallengeLength = 43;
    public const int LoginHandleLength = 43;
    public const int LoginHandleLifetimeMinutes = 10;
    public const int AuthorizationRequestRetentionHours = 24;

    /// <summary>
    /// Browser SMS send requests one continuation may count (<c>PS-03</c>). The maximum lives in
    /// the conditional send-budget update, not in the schema.
    /// </summary>
    public const int MaxSmsCodeSendsPerContinuation = 5;

    /// <summary>The <c>IN-17</c> bound of a submitted phone in UTF-16 code units, before normalization.</summary>
    public const int MaxSubmittedPhoneLength = 32;

    /// <summary>The <c>IN-18</c> bound of a submitted browser SMS one-time code in UTF-16 code units.</summary>
    public const int MaxSubmittedOtpLength = 16;
    public const int AuthorizationCodeLength = 43;
    public const int AuthorizationCodeLifetimeSeconds = 60;
    public const int AuthorizationCodeRetentionHours = 24;
    public const int MaxIdentitySessionAgeSeconds = 12 * 60 * 60;
    public const int IdentitySessionIdleTimeoutMinutes = 30;
    public const int IdentitySessionActivityThresholdMinutes = 1;
    public const int IdentitySessionRetentionHours = 24;
    public const int MaxIdentitySessionRevocationReasonLength = 32;

    public const int LogoutHandleLength = 43;
    public const int LogoutHandleLifetimeMinutes = 5;
    public const int LogoutRequestRetentionHours = 24;

    /// <summary>The <c>IN-31</c> bound of the prepared-logout <c>id_token_hint</c> in ASCII characters.</summary>
    public const int MaxLogoutIdTokenHintLength = 8192;

    /// <summary>The <c>IN-33</c> bounds of the prepared-logout <c>state</c> in ASCII characters.</summary>
    public const int MinLogoutStateLength = 22;
    public const int MaxLogoutStateLength = 128;

    /// <summary>
    /// The <c>IN-31</c> logout-hint key window: an ID token signed by a key that expired within
    /// this many hours still validates for logout preparation (only), because an ID token's short
    /// lifetime means a recently retired key may legitimately have signed it.
    /// </summary>
    public const int LogoutHintRetiredKeyHours = 24;

    /// <summary>
    /// The <c>IN-31</c> logout-hint freshness bound: the presented ID token's <c>iat</c> may be
    /// at most this many hours old. Only <c>exp</c> is ignored for this check, never this bound.
    /// </summary>
    public const int LogoutHintMaximumAgeHours = 24;

    /// <summary>
    /// The fixed 15-minute Confidential interactive access-token lifetime (<c>PS-13</c>);
    /// it never reads <see cref="JwtOptions.TokenExpirationHours"/>.
    /// </summary>
    public const int InteractiveAccessTokenLifetimeSeconds = 900;

    /// <summary>The fixed 5-minute Public interactive access-token lifetime.</summary>
    public const int PublicInteractiveAccessTokenLifetimeSeconds = 300;

    /// <summary>
    /// The fixed 5-minute lifetime of the interactive Authorization Code flow ID token
    /// (<c>PS-12</c>); an ID token is an authentication statement, not a bearer credential,
    /// so it outlives the code exchange only briefly.
    /// </summary>
    public const int InteractiveIdTokenLifetimeSeconds = 300;

    /// <summary>
    /// The bound on the serialized compact JWS of an interactive access token (<c>PS-13</c>).
    /// A longer token fails issuance before anything commits; it is never truncated or issued.
    /// </summary>
    public const int InteractiveTokenMaxSerializedLength = 8192;

    /// <summary>
    /// The fixed cap of an interactive refresh family's deadline (<c>EV-21</c>): a root row's
    /// <c>expires_at</c> is exactly this many days after creation. An interactive family outlives
    /// its identity session's idle and absolute expiry; what still ends it is an explicit
    /// revocation (logout, password change, account or application deactivation, refresh
    /// capability off), the application's session max-age, and this deadline.
    /// </summary>
    public const int InteractiveRefreshFamilyLifetimeDays = 7;
    public const int MaxRemarkLength = 500;
    public const int MaxNicknameLength = 100;
    public const int MaxKeyNameLength = 100;
    public const int MaxProviderNameLength = 100;

    /// <summary>
    /// The hard bound of account ids one <c>POST /api/gateway/users/batch</c> call may request.
    /// The admin console's largest batch caller asks for at most one page of 100 accounts, so 200
    /// leaves headroom without allowing an unbounded ID list.
    /// </summary>
    public const int MaxGatewayBatchUserIds = 200;
    public const int MaxProviderUserIdLength = 256;
    public const int MaxDirectoryKeyLength = 64;
    public const int MaxRefreshTokenLength = 256;
    public const int MaxAppNameLength = 200;
    public const int MaxPublicKeyModulusLength = 2048;
    public const int MaxEncryptedKeyLength = 4096;
    public const int MaxEncryptionSaltLength = 256;

    public const int DefaultCallbackTtlSeconds = 3600;

    public const int CallbackTtlNeverExpire = -1;

    public const int MaxClientIpLength = 64;
    public const int MaxAuthMethodLength = 50;
    public const int MaxEventTypeLength = 50;
    public const int MaxUserAgentLength = 512;
    public const int MaxFailureReasonLength = 500;
    public const int LoginHistoryRetentionDays = 90;

    // ---- OIDC interactive rate limits ----
    // Fixed single-process budgets per interactive endpoint class (issue #304): deliberately
    // constants rather than configuration, below the host-wide global limiter's per-IP budget
    // so the per-endpoint contract binds first, and above what any legitimate single client
    // needs. Rejections carry no queue: overload fails fast with the fixed response shape.

    public const int OidcAuthorizeRateLimitPerMinute = 90;
    public const int OidcLoginRateLimitPerMinute = 90;
    public const int OidcTokenRateLimitPerMinute = 90;
    public const int OidcUserInfoRateLimitPerMinute = 90;
    public const int OidcLogoutRateLimitPerMinute = 90;
    public const int OidcRevokeRateLimitPerMinute = 90;

    /// <summary>
    /// Browser SMS code send budget per source network (<c>PS-24</c> policy <c>oidc-sms-code</c>).
    /// Tighter than the other interactive budgets because every admitted request may deliver an
    /// SMS; the send route that registers the policy is delivered separately.
    /// </summary>
    public const int OidcSmsCodeRateLimitPerMinute = 20;

    // ---- OIDC shared rate-limit budget store (PS-24) ----
    // The window every Oidc*RateLimitPerMinute budget is counted in. The database clock decides
    // when a window starts and expires; the application clock never takes part.

    public const int OidcRateLimitWindowSeconds = 60;

    /// <summary>
    /// The total budget of one store call — opening the connection plus executing its single
    /// statement. A call exceeding it answers Unavailable; the statement is never replayed.
    /// </summary>
    public const int OidcRateLimitStoreTimeoutMilliseconds = 2000;

    /// <summary>A budget row is removable only this many hours after its window expired.</summary>
    public const int OidcRateLimitBucketRetentionHours = 24;

    /// <summary>The upper bound of rows one cleanup call deletes.</summary>
    public const int OidcRateLimitCleanupBatchSize = 1000;

    /// <summary>The upper bound of cleanup batches one CleanupWorker round runs.</summary>
    public const int OidcRateLimitCleanupMaxBatchesPerRound = 100;

    /// <summary>
    /// HKDF info of the key that turns a raw rate-limit partition key into its stored digest.
    /// Changing this value changes every digest, which resets every shared budget.
    /// </summary>
    public const string OidcRateLimitPartitionHkdfInfo = "SignaCore.OidcRateLimit.Partition.v1";

    // ---- Management bearer sessions (#360) ----
    // A management-only opaque credential with a fixed lifetime: no sliding and no refresh.

    public const int ManagementBearerLifetimeMinutes = 15;

    /// <summary>An expired session row is removable only this many hours after it expired.</summary>
    public const int ManagementBearerRetentionHours = 24;

    /// <summary>The upper bound of rows one cleanup batch deletes.</summary>
    public const int ManagementBearerCleanupBatchSize = 1000;

    /// <summary>The upper bound of cleanup batches one CleanupWorker round runs.</summary>
    public const int ManagementBearerCleanupMaxBatchesPerRound = 100;
}
