using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;
using Moq;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using SignaCore.Domain;
using SignaCore.Domain.Keys;
using SignaCore.Domain.Services;
using SignaCore.Host.Services;
using Xunit;

namespace SignaCore.Tests.Host;

public sealed class AccessTokenDelegationTests
{
    [Fact]
    public void FormRejectsMixedCredentialsAndRepeatedParameters()
    {
        var data = new Dictionary<string, StringValues>
        {
            ["grant_type"] = AccessTokenDelegation.Grant,
            ["audience"] = "resource",
            ["subject_token_type"] = AccessTokenDelegation.AccessToken,
            ["subject_token"] = "token"
        };
        Assert.True(AccessTokenDelegation.ValidForm(new FormCollection(data)));
        data["client_id"] = "another";
        Assert.False(AccessTokenDelegation.ValidForm(new FormCollection(data)));
        data.Remove("client_id");
        data["audience"] = new StringValues(["a", "b"]);
        Assert.False(AccessTokenDelegation.ValidForm(new FormCollection(data)));
    }

    [Theory]
    [InlineData("success")]
    [InlineData("disabled-policy")]
    [InlineData("shared")]
    [InlineData("wrong-source")]
    [InlineData("role")]
    [InlineData("inactive")]
    [InlineData("legacy-trust")]
    [InlineData("chain")]
    [InlineData("expired")]
    [InlineData("wrong-aud")]
    [InlineData("wrong-issuer")]
    [InlineData("wrong-key")]
    public async Task IssuesOnlyAnApprovedBoundAccessToken(string scenario)
    {
        using var rsa = RSA.Create(2048);
        using var other = RSA.Create(2048);
        var key = new RsaSecurityKey(rsa) { KeyId = "key" };
        var keys = new Mock<IKeyManager>();
        keys.Setup(k => k.GetCurrentKey()).Returns(key);
        keys.Setup(k => k.GetValidationKeys()).Returns([key]);
        var jwt = new JwtOptions { Issuer = "https://issuer", Audience = "shared" };
        var source = new AppRegistrationEntity
        {
            Id = Guid.NewGuid(),
            AppId = "portal",
            AudienceMode = scenario == "shared" ? default : AudienceMode.PerApplication
        };
        var target = new AppRegistrationEntity
        {
            Id = Guid.NewGuid(),
            AppId = "resource",
            CallbackUrl = "https://roles.example.org",
            AudienceMode = AudienceMode.PerApplication
        };
        var account = new AccountEntity { Id = Guid.NewGuid(), IsActive = scenario != "inactive" };
        var apps = new Mock<IAppRegistrationRepository>();
        apps.Setup(a => a.GetByAppIdAsync("resource", TestContext.Current.CancellationToken)).ReturnsAsync(target);
        var accounts = new Mock<IAccountRepository>();
        accounts.Setup(a => a.GetByIdAsync(account.Id, TestContext.Current.CancellationToken)).ReturnsAsync(account);
        var callback = new Mock<ICallbackService>();
        callback.Setup(c => c.FetchExternalClaimsAsync(target.CallbackUrl + "/", account.Id.ToString(), TestContext.Current.CancellationToken))
            .ReturnsAsync([new Claim("role", scenario == "role" ? "other" : "member"), new Claim("role", "admin")]);
        await using var db = new IdentityDbContext(new DbContextOptionsBuilder<IdentityDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString()).Options);
        db.AppExchangeTrusts.Add(new AppExchangeTrustEntity
        {
            AppRegistrationId = target.Id,
            SourceAppRegistrationId = source.Id,
            AllowDelegation = scenario != "legacy-trust"
        });
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Delegation:Enabled"] = "true",
            ["Delegation:Rules:0:Source"] = "portal",
            ["Delegation:Rules:0:Target"] = "resource",
            ["Delegation:Rules:0:Tenant"] = "test",
            ["Delegation:Rules:0:Role"] = "member",
            ["Delegation:Rules:0:Scopes:0"] = "read"
        }).Build();
        if (scenario == "success")
        {
            config["Delegation:Rules:0:Scopes:1"] = "obsolete";
            config["Delegation:Policy"] = """
                {"enabled":true,"rules":[{"source":"portal","target":"resource","tenant":"test","role":"member","scopes":["read"]}]}
                """;
        }
        else if (scenario == "disabled-policy")
        {
            config["Delegation:Policy"] = """{"enabled":false,"rules":[]}""";
        }

        var exchange = new AccessTokenDelegation(config, db, apps.Object, accounts.Object, keys.Object,
            jwt, callback.Object, NullLogger<AccessTokenDelegation>.Instance);
        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        var payload = new JwtPayload(scenario == "wrong-issuer" ? "https://another" : jwt.Issuer,
            scenario == "wrong-aud" ? "another" : JwtTokenService.ResolveAudience(source, jwt), [],
            DateTime.UtcNow.AddMinutes(-2), DateTime.UtcNow.AddSeconds(scenario == "expired" ? -1 : 90))
        {
            ["sub"] = account.Id.ToString(),
            ["client_id"] = scenario == "wrong-source" ? "other" : "portal"
        };
        if (scenario == "chain") payload["act"] = "previous";
        var raw = handler.WriteToken(new JwtSecurityToken(new JwtHeader(new SigningCredentials(
            scenario == "wrong-key" ? new RsaSecurityKey(other) : key, SecurityAlgorithms.RsaSha256))
        { ["typ"] = "at+jwt" }, payload));
        var result = await exchange.IssueAsync(source, raw, "resource", TestContext.Current.CancellationToken);
        if (scenario is not ("success" or "shared")) { Assert.Null(result); return; }
        Assert.NotNull(result);
        Assert.InRange(result.Lifetime, 1, 90);
        Assert.Equal("read", result.Scope);
        var principal = handler.ValidateToken(result.Token, new TokenValidationParameters
        { ValidIssuer = jwt.Issuer, ValidAudience = "resource", IssuerSigningKey = key, ValidTypes = ["at+jwt"] }, out _);
        Assert.Equal(account.Id.ToString(), principal.FindFirst("sub")?.Value);
        Assert.Equal("member", Assert.Single(principal.FindAll("role")).Value);
        Assert.Equal("{\"sub\":\"portal\"}", principal.FindFirst("act")?.Value);
        Assert.Equal("test", principal.FindFirst("tenant_id")?.Value);
    }
}
