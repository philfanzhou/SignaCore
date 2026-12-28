using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;

namespace SignaCore.Domain.Services;

public class GatewayValidationService
{
    private readonly IAppRegistrationRepository _appRegistrationRepository;
    private readonly AppSecretVerificationCache _secretCache;
    private readonly BcryptWorkGate _bcryptGate;

    public GatewayValidationService(
        IAppRegistrationRepository appRegistrationRepository,
        AppSecretVerificationCache secretCache,
        BcryptWorkGate bcryptGate)
    {
        _appRegistrationRepository = appRegistrationRepository;
        _secretCache = secretCache;
        _bcryptGate = bcryptGate;
    }

    /// <summary>
    /// Test/standalone construction with a private cache and gate; the DI composition injects the
    /// shared singletons so repeated requests across scopes share the cache and the concurrency cap.
    /// </summary>
    public GatewayValidationService(IAppRegistrationRepository appRegistrationRepository)
        : this(appRegistrationRepository, new AppSecretVerificationCache(), new BcryptWorkGate())
    {
    }

    public async Task<GatewayAuthResult> ValidateAsync(
        string? appId,
        string? appSecret,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(appId))
        {
            return GatewayAuthResult.Failure("AppId is required");
        }

        if (string.IsNullOrEmpty(appSecret))
        {
            return GatewayAuthResult.Failure("AppSecret is required");
        }

        // Admission is always decided on the live registration: deactivation, callback expiry and
        // secret rotation must take effect at once, so no cached snapshot is trusted for them.
        var app = await _appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null)
        {
            return GatewayAuthResult.Failure("AppId not registered");
        }

        if (!app.IsActive)
        {
            return GatewayAuthResult.Failure("App is disabled");
        }

        if (app.CallbackExpiresAt.HasValue && app.CallbackExpiresAt < DateTimeOffset.UtcNow)
        {
            return GatewayAuthResult.Failure("App registration has expired");
        }

        // A Public client holds no secret, and an empty hash is never a verifiable credential
        // (BCrypt throws on it instead of returning false): both fail closed with the exact shape
        // of a wrong secret — no exception, no 500, and no type or hash-state disclosure.
        if (app.ClientType == OidcClientType.Public || string.IsNullOrEmpty(app.AppSecretHash))
        {
            return GatewayAuthResult.Failure("AppSecret mismatch");
        }

        // The cache is keyed on the canonical app.AppId from the live registration, so request
        // casing never creates a second entry or misses invalidation. It only spares the BCrypt
        // work for a credential pair already verified against the current secret hash; a rotated
        // hash never matches a cached entry.
        var verifiedHash = _secretCache.TryGetVerifiedHash(app.AppId, appSecret);
        if (!string.Equals(verifiedHash, app.AppSecretHash, StringComparison.Ordinal))
        {
            var verified = await _bcryptGate.RunAsync(
                () => BCrypt.Net.BCrypt.Verify(appSecret, app.AppSecretHash),
                cancellationToken);
            if (!verified)
            {
                return GatewayAuthResult.Failure("AppSecret mismatch");
            }

            _secretCache.Store(app.AppId, appSecret, app.AppSecretHash);
        }

        return GatewayAuthResult.Success(app);
    }
}
