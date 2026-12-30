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
    [InlineData("/api/auth/token", true)]
    [InlineData("/api/auth/token", false)]
    [InlineData("/api/auth/sms-code", true)]
    [InlineData("/api/auth/sms-code", false)]
    [InlineData("/api/auth/revoke", true)]
    [InlineData("/api/auth/revoke", false)]
    [InlineData("/oauth2/session/bootstrap", true)]
    [InlineData("/oauth2/session/bootstrap", false)]
    [InlineData("/oauth2/session/bootstrap/logout", true)]
    [InlineData("/oauth2/session/bootstrap/logout", false)]
    public async Task CredentialEntryPointsAreRetired(string path, bool gateway)
    {
        using var http = gateway ? _fixture.CreateGatewayHttpClient() : _fixture.CreateHttpClient();
        using var response = await http.PostAsJsonAsync(path, new { grantType = "password" }, TestContext.Current.CancellationToken);
        Assert.True(response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed);
    }

    [Theory]
    [InlineData("password", true)]
    [InlineData("password", false)]
    [InlineData("sms", true)]
    [InlineData("sms", false)]
    [InlineData("ldap", true)]
    [InlineData("ldap", false)]
    [InlineData("wechat_code", true)]
    [InlineData("wechat_code", false)]
    [InlineData("urn:signacore:params:oauth:grant-type:sms", true)]
    [InlineData("urn:signacore:params:oauth:grant-type:sms", false)]
    [InlineData("urn:signacore:params:oauth:grant-type:ldap", true)]
    [InlineData("urn:signacore:params:oauth:grant-type:ldap", false)]
    [InlineData("urn:signacore:params:oauth:grant-type:wechat-code", true)]
    [InlineData("urn:signacore:params:oauth:grant-type:wechat-code", false)]
    public async Task DirectCredentialsNeverIssueTokens(string grant, bool basic)
    {
        using var http = basic ? CreateClientWithBasicAuth() : _fixture.CreateHttpClient();
        var fields = ClientForm(basic);
        fields["grant_type"] = grant;
        fields["username"] = IdentityServerFixture.AdminUsername;
        fields["password"] = IdentityServerFixture.AdminPassword;
        using var response = await http.PostAsync("/oauth2/token", new FormUrlEncodedContent(fields),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        Assert.Equal("unsupported_grant_type", body.GetProperty("error").GetString());
        Assert.False(body.TryGetProperty("access_token", out _));
    }

    [Theory]
    [InlineData("/oauth2/token")]
    [InlineData("/oauth2/revoke")]
    public async Task ConfidentialEndpointsRequireClientAuthentication(string path)
    {
        using var http = _fixture.CreateHttpClient();
        var form = path.EndsWith("/token", StringComparison.Ordinal)
            ? $"grant_type=authorization_code&code=unissued&client_id={IdentityServerFixture.GatewayAppId}"
            : "token=unknown";
        using var response = await http.PostAsync(path, new StringContent(form, Encoding.UTF8,
            "application/x-www-form-urlencoded"), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        Assert.Equal("invalid_client", body.GetProperty("error").GetString());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AuthenticatedRequestStillRequiresGrantType(bool basic)
    {
        using var http = basic ? CreateClientWithBasicAuth() : _fixture.CreateHttpClient();
        var fields = ClientForm(basic);
        fields["code"] = "unissued";
        using var response = await http.PostAsync("/oauth2/token", new FormUrlEncodedContent(fields),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);
        Assert.Equal("invalid_request", body.GetProperty("error").GetString());
    }

    private static Dictionary<string, string> ClientForm(bool basic) => basic ? [] : new()
    {
        ["client_id"] = IdentityServerFixture.GatewayAppId,
        ["client_secret"] = IdentityServerFixture.GatewayAppSecret
    };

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
