using SignaCore.Database.Entity;

namespace SignaCore.Host.Services;

internal static class ApplicationSessionLifetime
{
    /// <summary>
    /// EV-05 measures the application's maximum session age from authentication time.
    /// A session reaches the limit at the exact expiry instant.
    /// </summary>
    internal static bool HasReachedMaxAge(
        AppRegistrationEntity application,
        IdentitySessionEntity session,
        DateTimeOffset now) =>
        application.IdentitySessionMaxAgeSeconds is int maxAgeSeconds
        && now >= session.AuthTime.AddSeconds(maxAgeSeconds);
}
