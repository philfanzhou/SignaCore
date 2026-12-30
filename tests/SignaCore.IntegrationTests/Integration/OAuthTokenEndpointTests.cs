using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Domain.Services;
using SignaCore.Host;
using Xunit;

namespace SignaCore.Tests.Integration;

/// <summary>
/// RFC 6749 wire contract for <c>/oauth2/token</c>: form-encoded input, Basic/post client
/// authentication, <c>access_token</c>/<c>token_type</c>/<c>expires_in</c> output, and 4xx failures with
/// an <c>error</c> code. Direct credential grants and retired routes cannot issue tokens.
/// </summary>
[Collection(SqliteProcessState.CollectionName)]
[UsesProcessWideSqlitePoolClearing]
public class OAuthTokenEndpointTests : IClassFixture<IdentityServerFixture>
{
    private readonly IdentityServerFixture _fixture;

    public OAuthTokenEndpointTests(IdentityServerFixture fixture)
    {
        _fixture = fixture;
    }

    [Theory]
    [InlineData("/api/auth/token")]
    [InlineData("/api/auth/sms-code")]
    [InlineData("/api/auth/revoke")]
    [InlineData("/oauth2/session/bootstrap")]
    [InlineData("/oauth2/session/bootstrap/logout")]
    public async Task CredentialEntryPointsAreRetired(string path)
    {
        using var http = _fixture.CreateGatewayHttpClient();
        using var response = await http.PostAsJsonAsync(path, new { grantType = "password" }, TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed);
    }

    [Theory]
    [InlineData("password")]
    [InlineData("sms")]
    [InlineData("ldap")]
    [InlineData("wechat_code")]
    [InlineData("urn:signacore:params:oauth:grant-type:sms")]
    [InlineData("urn:signacore:params:oauth:grant-type:ldap")]
    [InlineData("urn:signacore:params:oauth:grant-type:wechat-code")]
    public async Task DirectCredentialsNeverIssueTokens(string grant)
    {
        using var http = CreateClientWithBasicAuth();
        using var response = await http.PostAsync("/oauth2/token", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["grant_type"] = grant,
                ["username"] = IdentityServerFixture.AdminUsername,
                ["password"] = IdentityServerFixture.AdminPassword
            }), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        Assert.Equal("unsupported_grant_type", body.GetProperty("error").GetString());
        Assert.False(body.TryGetProperty("access_token", out _));
    }

    [Fact]
    public async Task InvalidClientIsRejectedBeforeGrantSelection()
    {
        using var http = CreateClientWithBasicAuth("wrong");
        using var response = await http.PostAsync("/oauth2/token", PasswordGrant(), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    private static FormUrlEncodedContent PasswordGrant() => new(new Dictionary<string, string>
    {
        ["grant_type"] = IdentityConstants.GrantTypePassword,
        ["username"] = IdentityServerFixture.AdminUsername,
        ["password"] = IdentityServerFixture.AdminPassword
    });

    private HttpClient CreateClientWithBasicAuth(string? secret = null)
    {
        var http = _fixture.CreateHttpClient();
        var credentials = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            $"{IdentityServerFixture.GatewayAppId}:{secret ?? IdentityServerFixture.GatewayAppSecret}"));
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", credentials);
        return http;
    }
}
