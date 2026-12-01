using SignaCore.Database.Entity;

namespace SignaCore.Host.Services;

internal static class ApplicationSessionLifetime
{
    internal static bool HasReachedMaxAge(
        AppRegistrationEntity application,
        IdentitySessionEntity session,
        DateTimeOffset now) =>
        application.IdentitySessionMaxAgeSeconds is int maxAgeSeconds
        && now >= session.AuthTime.AddSeconds(maxAgeSeconds);
}
