using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using SignaCore.Database;
using SignaCore.Database.Entity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace SignaCore.Tests.Integration;

/// <summary>Trust cannot revive a retired cross-client refresh grant.</summary>
[Collection(SqliteProcessState.CollectionName)]
[UsesProcessWideSqlitePoolClearing]
public class CrossApplicationExchangeTests : IClassFixture<IdentityServerFixture>
{
    private readonly IdentityServerFixture _fixture;

    public CrossApplicationExchangeTests(IdentityServerFixture fixture)
    {
        _fixture = fixture;
    }

    [Fact]
    public async Task OtherClientsRefreshIsRejectedWithAndWithoutDirectedTrust()
    {
        var source = await SeedAppAsync("source");
        var target = await SeedAppAsync("target");
        var raw = SignaCore.Domain.Services.RefreshTokenFamilyStore.GenerateRefreshToken();
        var id = Guid.NewGuid();
        var ct = TestContext.Current.CancellationToken;
        using var scope = _fixture.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
        var account = await _fixture.GetAdminAccountIdAsync();
        var password = await db.PasswordCredentials.FirstAsync(p => p.AccountId == account, ct);
        var session = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        db.IdentitySessions.Add(new IdentitySessionEntity
        {
            Id = session, AccountId = account, PasswordCredentialId = password.Id,
            AuthMethod = IdentityConstants.AuthMethodPassword, AuthTime = now, LastSeenAt = now,
            IdleExpiresAt = now.AddMinutes(30), AbsoluteExpiresAt = now.AddHours(1)
        });
        db.RefreshTokens.Add(new RefreshTokenEntity
        {
            Id = id, FamilyId = id, AccountId = account,
            IdentitySessionId = session, AuthTime = now, Scope = "openid offline_access",
            AppId = source.AppId, TokenValue = RefreshTokenDigest.Compute(raw),
            CreatedAt = DateTimeOffset.UtcNow, ExpiresAt = DateTimeOffset.UtcNow.AddDays(1)
        });
        await db.SaveChangesAsync(ct);

        await AssertRejectedAsync(target);
        await AddExchangeTrustAsync(target.AppId, source.AppId);
        await AssertRejectedAsync(target);
        using var admin = await _fixture.CreateAdminHttpClientAsync();
        using var removed = await admin.DeleteAsync(
            $"/api/admin/apps/{target.AppId}/exchange-trusts/{source.AppId}", ct);
        removed.EnsureSuccessStatusCode();
        await AssertRejectedAsync(target);
        var row = await db.RefreshTokens.AsNoTracking().SingleAsync(r => r.FamilyId == id, ct);
        Assert.False(row.IsRevoked);
        Assert.Null(row.ConsumedAt);

        async Task AssertRejectedAsync(TestApp client)
        {
            using var result = await RefreshAsync(client, raw);
            Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
            Assert.Equal("invalid_grant", await ReadErrorAsync(result));
        }
    }

    [Fact]
    public async Task AnApplicationCannotTrustItself()
    {
        var app = await SeedAppAsync("self-trust");

        using var admin = await _fixture.CreateAdminHttpClientAsync();
        var response = await admin.PostAsJsonAsync(
            $"/api/admin/apps/{app.AppId}/exchange-trusts",
            new { sourceAppId = app.AppId },
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    private sealed record TestApp(string AppId, string AppSecret);

    private async Task<TestApp> SeedAppAsync(string prefix)
    {
        var app = new TestApp($"{prefix}_{Guid.NewGuid():N}", $"secret_{Guid.NewGuid():N}");
        await _fixture.SeedGatewayAppAsync(app.AppId, app.AppSecret);
        return app;
    }

    private async Task AddExchangeTrustAsync(string appId, string sourceAppId)
    {
        using var admin = await _fixture.CreateAdminHttpClientAsync();
        var response = await admin.PostAsJsonAsync(
            $"/api/admin/apps/{appId}/exchange-trusts", new { sourceAppId });
        response.EnsureSuccessStatusCode();
    }

    private async Task<HttpResponseMessage> RefreshAsync(TestApp app, string refreshToken)
    {
        using var http = CreateClientFor(app);
        return await http.PostAsync("/oauth2/token", new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["grant_type"] = IdentityConstants.GrantTypeRefreshToken,
                ["refresh_token"] = refreshToken
            }));
    }

    private HttpClient CreateClientFor(TestApp app)
    {
        var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
            "Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{app.AppId}:{app.AppSecret}")));
        return http;
    }

    private static async Task<string?> ReadErrorAsync(HttpResponseMessage response)
    {
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        return body.GetProperty("error").GetString();
    }
}
