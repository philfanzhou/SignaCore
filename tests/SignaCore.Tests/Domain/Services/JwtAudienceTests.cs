using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Domain.Services;
using Xunit;

namespace SignaCore.Tests.Domain.Services;

public class JwtAudienceTests
{
    private static readonly JwtOptions Options = new()
    {
        Issuer = "https://id.example.com",
        Audience = "SignaCore.Services",
        TokenExpirationHours = 2
    };

    /// <summary>
    /// The default mode keeps the historical behaviour: every application shares the
    /// deployment-level audience.
    /// </summary>
    [Fact]
    public void ResolveAudience_SharedMode_UsesTheDeploymentAudience()
    {
        var app = new AppRegistrationEntity { AppId = "orders", AudienceMode = AudienceMode.Shared };

        Assert.Equal("SignaCore.Services", JwtTokenService.ResolveAudience(app, Options));
    }

    /// <summary>
    /// In the isolating mode, <c>aud</c> is the application's own AppId — which is exactly the fix
    /// for "a token minted for A also validates at B".
    /// </summary>
    [Fact]
    public void ResolveAudience_PerApplicationMode_UsesTheApplicationIdentifier()
    {
        var app = new AppRegistrationEntity { AppId = "orders", AudienceMode = AudienceMode.PerApplication };

        Assert.Equal("orders", JwtTokenService.ResolveAudience(app, Options));
    }

}
