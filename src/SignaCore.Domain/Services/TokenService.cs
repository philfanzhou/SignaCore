using SignaCore.Database;
using SignaCore.Database.Entity;

namespace SignaCore.Domain.Services;

public static class JwtTokenService
{
    /// <summary>
    /// RFC 9068 §2.1: an access token in JWT form carries <c>typ: at+jwt</c> so a resource server can
    /// tell it apart from any other JWT signed by the same issuer.
    /// </summary>
    public const string AccessTokenType = "at+jwt";

    /// <summary>
    /// The audience an application's tokens must carry. Kept next to token creation so the issuing side
    /// and the validating side (JwtBearer audience validation in the host) cannot drift apart.
    /// </summary>
    public static string ResolveAudience(AppRegistrationEntity app, JwtOptions jwtOptions) =>
        app.AudienceMode == AudienceMode.PerApplication ? app.AppId : jwtOptions.Audience;
}
