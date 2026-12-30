using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Domain;
using SignaCore.Domain.Services;
using SignaCore.Host;
using Xunit;

namespace SignaCore.Tests.Integration;

/// <summary>
/// The SQLite HTTP contract of the interactive <c>refresh_token</c> branch (#98): the exact
/// <c>PS-15</c> success response of one committed rotation and of a chained rotation, the
/// <c>EV-31</c> reuse disposal with its one id-only audit, the single-instance <c>EV-30</c>
/// concurrency outcome, the <c>EV-32</c> family-revoking rejections, the legacy boundary
/// (<c>EV-33</c> — a legacy presentation keeps its own wire answers), the
/// <c>IN-20</c>/<c>IN-26</c>/<c>IN-27</c> input contract, the <c>AC-12</c> Discovery activation,
/// and the <c>DF-09</c> canary scan of the audit surface. Tokens, codes, and sessions are
/// obtained through the real endpoints and stores, never raw SQL.
/// </summary>
[Collection(SqliteProcessState.CollectionName)]
[UsesProcessWideSqlitePoolClearing]
public sealed class OAuthInteractiveRefreshRotationTests : IClassFixture<IdentityServerFixture>
{
    private const string AppId = "refresh-rotation-app";
    private const string AppSecret = "refresh-rotation-secret-canary";
    private const string OtherAppId = "refresh-rotation-other-app";
    private const string OtherAppSecret = "refresh-rotation-other-secret";
    private const string Username = "refresh_rotation_user";

    private const string RedirectUri = "https://bff.rotation.test/callback?tenant=unit";
    private const string Nonce = "rotation-nonce-0123456789abcdef";

    // RFC 7636 appendix B.
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    private const string OfflineScope = "openid profile offline_access";
    private const string ReplayedAction = "oidc.refresh.replayed";
    private const string InvalidGrantDescription = "The refresh token is invalid.";

    private readonly IdentityServerFixture _fixture;

    public OAuthInteractiveRefreshRotationTests(IdentityServerFixture fixture)
    {
        _fixture = fixture;
    }

    [Theory]
    [InlineData("owner", true)]
    [InlineData("owner", false)]
    [InlineData("other", true)]
    [InlineData("other", false)]
    [InlineData("unknown", true)]
    [InlineData("unknown", false)]
    public async Task Revoke_IsIdempotentAndOnlyAffectsTheOwnersNamedMember(string presentation, bool withHint)
    {
        var seed = await SeedRedeemedFamilyAsync();
        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = presentation == "other"
            ? BasicHeader(IdentityServerFixture.GatewayAppId, IdentityServerFixture.GatewayAppSecret)
            : BasicHeader(AppId, AppSecret);
        var fields = new Dictionary<string, string>
        {
            ["token"] = presentation == "unknown" ? RefreshTokenFamilyStore.GenerateRefreshToken() : seed.RefreshToken
        };
        if (withHint) fields["token_type_hint"] = "refresh_token";
        for (int attempt = 0; attempt < 2; attempt++)
        {
            using var response = await http.PostAsync("/oauth2/revoke", new FormUrlEncodedContent(fields),
                TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Empty(await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
            var member = Assert.Single(await GetFamilyAsync(seed.RootId));
            Assert.Equal(presentation == "owner", member.IsRevoked);
            Assert.Null(member.ConsumedAt);
        }
    }

    [Fact]
    public async Task ConfidentialRefresh_CannotBeReadByAnotherApplicationsOrigin()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);
        http.DefaultRequestHeaders.TryAddWithoutValidation("Origin", "https://unrelated.test");
        using var response = await http.PostAsync("/oauth2/token",
            RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.False(response.Headers.Contains("Access-Control-Allow-Credentials"));
        Assert.Contains("Origin", response.Headers.Vary);
        Assert.Contains("no-store", response.Headers.CacheControl!.ToString());
    }

    // ---- Acceptance 1: PS-15 success and the chained rotation ----

    [Fact]
    public async Task PublicRefresh_OnlyASeededCompleteFamilyRotatesWithoutASecret()
    {
        var seeded = await SeedPublicFamilyAsync();
        using var http = _fixture.CreateHttpClient();
        using var response = await http.PostAsync("/oauth2/token",
            RefreshForm(seeded.RefreshToken, extra: [("client_id", AppId)]),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(OfflineScope, body.GetProperty("scope").GetString());
        var access = new JwtSecurityTokenHandler().ReadJwtToken(body.GetProperty("access_token").GetString());
        Assert.Equal(AppId, Assert.Single(access.Audiences));
        Assert.Equal(body.GetProperty("expires_in").GetInt64(),
            (long)(access.ValidTo - access.ValidFrom).TotalSeconds);
        var family = await GetFamilyAsync(seeded.RootId);
        Assert.Equal(2, family.Count);
        Assert.Single(family, row => row.ParentId == seeded.RootId && !row.IsRevoked);
    }

    [Theory]
    [InlineData("opt-out")]
    [InlineData("missing-max-age")]
    [InlineData("excess-max-age")]
    [InlineData("missing-family-scope")]
    public async Task PublicRefresh_CurrentPolicyRejectsAnUnusedMemberWithoutAChild(string change)
    {
        var seeded = await SeedPublicFamilyAsync();
        using (var scope = _fixture.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
            var app = await db.AppRegistrations.SingleAsync(row => row.Id == seeded.ApplicationId,
                TestContext.Current.CancellationToken);
            if (change == "opt-out") app.AllowRefreshToken = false;
            if (change == "missing-max-age") app.IdentitySessionMaxAgeSeconds = null;
            if (change == "excess-max-age") app.IdentitySessionMaxAgeSeconds = 43201;
            if (change == "missing-family-scope")
            {
                var root = await db.RefreshTokens.SingleAsync(row => row.Id == seeded.RootId,
                    TestContext.Current.CancellationToken);
                root.Scope = "openid profile";
            }
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        using var http = _fixture.CreateHttpClient();
        using var response = await http.PostAsync("/oauth2/token",
            RefreshForm(seeded.RefreshToken, extra: [("client_id", AppId)]),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(
            cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
        var family = await GetFamilyAsync(seeded.RootId);
        Assert.Single(family);
        Assert.Null(family[0].ConsumedAt);
    }

    [Fact]
    public async Task PublicRefresh_ConsumedMemberStillRevokesItsChildAfterPolicyOptOut()
    {
        var seeded = await SeedPublicFamilyAsync();
        using var http = _fixture.CreateHttpClient();
        using (var first = await http.PostAsync("/oauth2/token",
            RefreshForm(seeded.RefreshToken, extra: [("client_id", AppId)]),
            TestContext.Current.CancellationToken))
        {
            Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        }
        using (var scope = _fixture.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
            var app = await db.AppRegistrations.SingleAsync(row => row.Id == seeded.ApplicationId,
                TestContext.Current.CancellationToken);
            app.AllowRefreshToken = false;
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        }
        using var replay = await http.PostAsync("/oauth2/token",
            RefreshForm(seeded.RefreshToken, extra: [("client_id", AppId)]),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        var family = await GetFamilyAsync(seeded.RootId);
        Assert.Equal(2, family.Count);
        Assert.Single(family, row => row.ParentId == seeded.RootId && row.IsRevoked);
    }

    [Fact]
    public async Task PublicRefresh_MissingLegacyAndOtherClientNeverReachLegacyGrant()
    {
        var seeded = await SeedPublicFamilyAsync();
        var legacyToken = RefreshTokenFamilyStore.GenerateRefreshToken();
        var legacyId = Guid.NewGuid();
        using (var scope = _fixture.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
            db.RefreshTokens.Add(new RefreshTokenEntity
            {
                Id = legacyId,
                FamilyId = legacyId,
                AccountId = seeded.AccountId,
                AppId = AppId,
                TokenValue = RefreshTokenDigest.Compute(legacyToken),
                CreatedAt = DateTimeOffset.UtcNow,
                ExpiresAt = DateTimeOffset.UtcNow.AddDays(1)
            });
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        }
        using var http = _fixture.CreateHttpClient();
        foreach (var (refresh, clientId) in new[]
                 {
                     ("missing-public-token", AppId),
                     (legacyToken, AppId),
                     (seeded.RefreshToken, OtherAppId)
                 })
        {
            using var response = await http.PostAsync("/oauth2/token",
                RefreshForm(refresh, extra: [("client_id", clientId)]),
                TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            var error = await response.Content.ReadFromJsonAsync<JsonElement>(
                cancellationToken: TestContext.Current.CancellationToken);
            Assert.Equal("invalid_grant", error.GetProperty("error").GetString());
        }

        Assert.Single(await GetFamilyAsync(seeded.RootId));
        var legacy = await QueryAsync(db => db.RefreshTokens.AsNoTracking()
            .SingleAsync(row => row.Id == legacyId, TestContext.Current.CancellationToken));
        Assert.False(legacy.IsRevoked);

        using (var scope = _fixture.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
            var app = await db.AppRegistrations.SingleAsync(row => row.Id == seeded.ApplicationId,
                TestContext.Current.CancellationToken);
            app.IsActive = false;
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        }
        using var disabled = await http.PostAsync("/oauth2/token",
            RefreshForm(seeded.RefreshToken, extra: [("client_id", AppId)]),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, disabled.StatusCode);
        Assert.Single(await GetFamilyAsync(seeded.RootId));
    }

    [Fact]
    public async Task PublicRefresh_DuplicateClientIdAndCredentialMixAreRejected()
    {
        var seeded = await SeedPublicFamilyAsync();
        using var http = _fixture.CreateHttpClient();
        using var duplicate = await http.PostAsync("/oauth2/token",
            RefreshForm(seeded.RefreshToken,
                extra: [("client_id", AppId), ("client_id", AppId)]),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, duplicate.StatusCode);

        using var duplicateGrant = await http.PostAsync("/oauth2/token",
            RefreshForm(seeded.RefreshToken,
                extra: [("client_id", AppId), ("grant_type", "refresh_token")]),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, duplicateGrant.StatusCode);

        using var withSecret = await http.PostAsync("/oauth2/token",
            RefreshForm(seeded.RefreshToken,
                extra: [("client_id", AppId), ("client_secret", "invalid")]),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Unauthorized, withSecret.StatusCode);
        Assert.Single(await GetFamilyAsync(seeded.RootId));
    }

    [Fact]
    public async Task PublicRefresh_ConcurrentRequestsKeepOneChildAndReuseRevokesIt()
    {
        var seeded = await SeedPublicFamilyAsync();
        using var http = _fixture.CreateHttpClient();
        var responses = await Task.WhenAll(
            http.PostAsync("/oauth2/token", RefreshForm(seeded.RefreshToken, extra: [("client_id", AppId)]), TestContext.Current.CancellationToken),
            http.PostAsync("/oauth2/token", RefreshForm(seeded.RefreshToken, extra: [("client_id", AppId)]), TestContext.Current.CancellationToken));
        Assert.Single(responses, response => response.StatusCode == HttpStatusCode.OK);
        Assert.Single(responses, response => response.StatusCode == HttpStatusCode.BadRequest);
        var family = await GetFamilyAsync(seeded.RootId);
        Assert.Equal(2, family.Count);
        Assert.Single(family, row => row.ParentId == seeded.RootId && row.IsRevoked);
        foreach (var response in responses)
        {
            response.Dispose();
        }
    }

    [Fact]
    public async Task Rotate_ReevaluatesTheBootstrapAdministratorRole()
    {
        var ct = TestContext.Current.CancellationToken;
        var seeded = await SeedRedeemedFamilyAsync(IdentityServerFixture.AdminUsername);
        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);
        using var first = await http.PostAsync("/oauth2/token", RefreshForm(seeded.RefreshToken), ct);
        var tokens = await AssertPs15SuccessAsync(first, seeded);
        var handler = new JwtSecurityTokenHandler();
        Assert.Equal("admin", Assert.IsType<string>(handler.ReadJwtToken(tokens.IdToken).Payload["role"]));
        Assert.False(handler.ReadJwtToken(tokens.AccessToken).Payload.ContainsKey("role"));

        using var otherAdministrator = _fixture.WithTestServices(services =>
            services.AddSingleton(new AdminIdentityOptions { Username = Username }));
        using var otherClient = otherAdministrator.CreateClient();
        otherClient.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);
        using var second = await otherClient.PostAsync("/oauth2/token", RefreshForm(tokens.RefreshToken), ct);
        var rotated = await AssertPs15SuccessAsync(second, seeded with { RefreshToken = tokens.RefreshToken });
        Assert.False(handler.ReadJwtToken(rotated.IdToken).Payload.ContainsKey("role"));
    }

    [Fact]
    public async Task Rotate_ReturnsThePs15ResponseAndGrowsTheFamily()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);

        var response = await http.PostAsync(
            "/oauth2/token",
            RefreshForm(seeded.RefreshToken),
            TestContext.Current.CancellationToken);
        var body = await AssertPs15SuccessAsync(response, seeded);

        // The chain rotates again: the child is a fully usable member of the same family.
        var second = await http.PostAsync(
            "/oauth2/token",
            RefreshForm(body.RefreshToken),
            TestContext.Current.CancellationToken);
        var secondBody = await AssertPs15SuccessAsync(second, seeded);
        Assert.NotEqual(body.RefreshToken, secondBody.RefreshToken);

        var family = await GetFamilyAsync(seeded.RootId);
        Assert.Equal(3, family.Count);
        Assert.All(family, row => Assert.Equal(seeded.RootId, row.FamilyId));
        // The presented members are consumed; only the newest child stays live.
        Assert.Equal(2, family.Count(row => row.ConsumedAt is not null));
        Assert.Single(family, row => row.ConsumedAt is null && !row.IsRevoked);
        Assert.Empty(await GetReplayAuditsAsync(seeded.RootId));
    }

    [Fact]
    public async Task Rotate_WithPostAuthentication_ReturnsTheSameShape()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        using var http = _fixture.CreateHttpClient();

        var response = await http.PostAsync(
            "/oauth2/token",
            RefreshForm(seeded.RefreshToken, withPostCredentials: true),
            TestContext.Current.CancellationToken);

        await AssertPs15SuccessAsync(response, seeded);
    }

    // ---- Acceptance 2: EV-31 reuse ----

    [Fact]
    public async Task Rotate_OnReplay_RejectsRevokesLiveDescendantsAndAuditsOnce()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);

        using var first = await http.PostAsync(
            "/oauth2/token", RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken);
        var firstBody = await AssertPs15SuccessAsync(first, seeded);

        // Presenting the consumed root again: generic invalid_grant, the winner's live child
        // revoked, the session untouched, exactly one id-only audit.
        using var replay = await http.PostAsync(
            "/oauth2/token", RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken);
        await AssertInvalidGrantAsync(replay, expectReplayAudit: true, rootId: seeded.RootId);

        var family = await GetFamilyAsync(seeded.RootId);
        Assert.Equal(2, family.Count);
        Assert.Single(family, row => row.ConsumedAt is not null && !row.IsRevoked);
        Assert.Single(family, row => row.ConsumedAt is null && row.IsRevoked);

        var session = await QueryAsync(context => context.IdentitySessions.AsNoTracking()
            .SingleAsync(row => row.Id == seeded.SessionId, TestContext.Current.CancellationToken));
        Assert.Null(session.RevokedAt);

        var audit = Assert.Single(await GetReplayAuditsAsync(seeded.RootId));
        Assert.Equal("refreshtokenfamily", audit.TargetType);
        Assert.Equal(seeded.RootId.ToString("D"), audit.TargetId);
        Assert.Equal(seeded.AccountId.ToString(), audit.OperatorId);
        Assert.Equal($"family:{seeded.RootId:D};member:{seeded.RootId:D};revoked:1;app:{AppId}", audit.SecurityDescription);
        // DF-09 canary: neither the presented nor the issued plaintext ever reaches the audit.
        Assert.DoesNotContain(seeded.RefreshToken, audit.SecurityDescription, StringComparison.Ordinal);
        Assert.DoesNotContain(firstBody.RefreshToken, audit.SecurityDescription, StringComparison.Ordinal);

        // The revoked child is unusable too: an explicitly revoked member adds no write and no
        // second audit.
        using var childReplay = await http.PostAsync(
            "/oauth2/token", RefreshForm(firstBody.RefreshToken), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, childReplay.StatusCode);
        Assert.Single(await GetReplayAuditsAsync(seeded.RootId));
    }

    // ---- Acceptance 3: EV-30 concurrency, the single-instance form ----

    [Fact]
    public async Task Rotate_ConcurrentlyOnTheSingleInstance_ProducesExactlyOneWinner()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);

        var responses = await Task.WhenAll(
            http.PostAsync("/oauth2/token", RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken),
            http.PostAsync("/oauth2/token", RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken));

        Assert.Equal(1, responses.Count(response => response.StatusCode == HttpStatusCode.OK));
        var loser = Assert.Single(responses, response => response.StatusCode != HttpStatusCode.OK);
        var loserBody = await loser.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("invalid_grant", loserBody.GetProperty("error").GetString());

        // One root plus exactly one child; the winner's child was revoked by the loser's reuse
        // disposal, so nothing in the family remains usable.
        var family = await GetFamilyAsync(seeded.RootId);
        Assert.Equal(2, family.Count);
        Assert.Single(family, row => row.ConsumedAt is not null);
        Assert.All(family.Where(row => row.ConsumedAt is null), row => Assert.True(row.IsRevoked));
        Assert.Single(await GetReplayAuditsAsync(seeded.RootId));
    }

    // ---- Acceptance 4: EV-32 state propagation over HTTP ----

    [Fact]
    public async Task Rotate_AfterACommittedSessionRevocation_RevokesTheFamilyAndRejects()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        await ExecuteAsync(context => context.IdentitySessions
            .Where(row => row.Id == seeded.SessionId)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(row => row.RevokedAt, DateTimeOffset.UtcNow)
                .SetProperty(row => row.RevocationReason, "administrative"),
                TestContext.Current.CancellationToken));

        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);
        using var response = await http.PostAsync(
            "/oauth2/token", RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken);

        await AssertInvalidGrantAsync(response, expectReplayAudit: false, rootId: seeded.RootId);
        Assert.True((await GetFamilyAsync(seeded.RootId)).All(row => row.IsRevoked));
    }

    [Fact]
    public async Task Rotate_WhenTheSessionIdledOut_StillRotatesTheFamily()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        await ExecuteAsync(context => context.IdentitySessions
            .Where(row => row.Id == seeded.SessionId)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(row => row.IdleExpiresAt, DateTimeOffset.UtcNow.AddMinutes(-1)),
                TestContext.Current.CancellationToken));

        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);
        using var response = await http.PostAsync(
            "/oauth2/token", RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken);
        await AssertPs15SuccessAsync(response, seeded);

        var family = await GetFamilyAsync(seeded.RootId);
        Assert.Equal(2, family.Count);
        Assert.All(family, row => Assert.False(row.IsRevoked));
        // EV-04: refresh never slides the session; the idle deadline stays in the past.
        var session = await QueryAsync(context => context.IdentitySessions.AsNoTracking()
            .SingleAsync(row => row.Id == seeded.SessionId, TestContext.Current.CancellationToken));
        Assert.True(session.IdleExpiresAt < DateTimeOffset.UtcNow);
    }

    [Fact]
    public async Task Rotate_WhenScopeWasRemoved_RevokesTheFamilyAndRejects()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        await ExecuteAsync(context => context.AppRegistrations
            .Where(row => row.Id == seeded.ApplicationId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(
                row => row.AllowedScopes, "openid profile"),
                TestContext.Current.CancellationToken));

        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);
        using var response = await http.PostAsync(
            "/oauth2/token", RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken);

        await AssertInvalidGrantAsync(response, expectReplayAudit: false, rootId: seeded.RootId);
        Assert.True((await GetFamilyAsync(seeded.RootId)).All(row => row.IsRevoked));
    }

    [Fact]
    public async Task Rotate_WhenTheApplicationWasDeactivated_RejectsWithoutAFamilyWrite()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        await ExecuteAsync(context => context.AppRegistrations
            .Where(row => row.Id == seeded.ApplicationId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(row => row.IsActive, false),
                TestContext.Current.CancellationToken));

        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);
        using var response = await http.PostAsync(
            "/oauth2/token", RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken);

        // EV-09/IN-20: a deactivated application fails client authentication before any refresh
        // decision; the family keeps its facts and no audit appears.
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.DoesNotContain((await GetFamilyAsync(seeded.RootId)), row => row.IsRevoked);
        Assert.Empty(await GetReplayAuditsAsync(seeded.RootId));
    }

    [Fact]
    public async Task Rotate_WhenTheAccountWasDisabled_RejectsWithoutWrites()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        await ExecuteAsync(context => context.Accounts
            .Where(row => row.Id == seeded.AccountId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(row => row.IsActive, false),
                TestContext.Current.CancellationToken));

        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);
        using var response = await http.PostAsync(
            "/oauth2/token", RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken);

        await AssertInvalidGrantAsync(response, expectReplayAudit: false, rootId: seeded.RootId);
        Assert.DoesNotContain((await GetFamilyAsync(seeded.RootId)), row => row.IsRevoked);
    }

    // ---- Acceptance 5: the legacy boundary (EV-33) ----

    [Fact]
    public async Task Rotate_ForAnotherClientsFamily_RejectsWithoutSideEffects()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        using var attacker = _fixture.CreateHttpClient();
        attacker.DefaultRequestHeaders.Authorization = BasicHeader(OtherAppId, OtherAppSecret);

        using var response = await attacker.PostAsync(
            "/oauth2/token", RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken);

        await AssertInvalidGrantAsync(response, expectReplayAudit: false, rootId: seeded.RootId);
        var family = await GetFamilyAsync(seeded.RootId);
        Assert.Single(family);
        Assert.Null(family[0].ConsumedAt);
    }

    [Fact]
    public async Task Rotate_AMissingDigestIsAlwaysInvalidGrant()
    {
        await SeedAppAsync();
        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);

        using var missing = await http.PostAsync(
            "/oauth2/token",
            RefreshForm("this-token-never-existed"),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
        var missingBody = await missing.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("invalid_grant", missingBody.GetProperty("error").GetString());

        using var scoped = await http.PostAsync(
            "/oauth2/token",
            RefreshForm("this-token-never-existed", extra: [("scope", "openid")]),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, scoped.StatusCode);
        var scopedBody = await scoped.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("invalid_grant", scopedBody.GetProperty("error").GetString());
    }

    // ---- Acceptance 6: the input contract (IN-20/IN-26/IN-27) ----

    [Fact]
    public async Task Rotate_WithAnInteractiveMemberAndAScopeField_RejectsWithInvalidRequest()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);

        var response = await http.PostAsync(
            "/oauth2/token",
            RefreshForm(seeded.RefreshToken, extra: [("scope", "openid")]),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("invalid_request", body.GetProperty("error").GetString());
        // The interactive member was never consumed.
        Assert.Null((await GetFamilyAsync(seeded.RootId))[0].ConsumedAt);
    }

    [Fact]
    public async Task Rotate_WithMixedClientCredentials_Answers401InvalidClient()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);

        var response = await http.PostAsync(
            "/oauth2/token",
            RefreshForm(seeded.RefreshToken, withPostCredentials: true),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains(response.Headers.WwwAuthenticate, header => header.Scheme == "Basic");
        Assert.Null((await GetFamilyAsync(seeded.RootId))[0].ConsumedAt);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(257)]
    public async Task Rotate_WithAnOutOfBoundTokenLength_RejectsWithInvalidRequest(int length)
    {
        await SeedAppAsync();
        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);

        var response = await http.PostAsync(
            "/oauth2/token",
            RefreshForm(new string('a', length)),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("invalid_request", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Rotate_WithADuplicateRefreshTokenField_RejectsWithInvalidRequest()
    {
        await SeedAppAsync();
        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);

        var response = await http.PostAsync("/oauth2/token", new FormUrlEncodedContent(new List<KeyValuePair<string, string>>
        {
            new("grant_type", "refresh_token"),
            new("refresh_token", "first-token"),
            new("refresh_token", "second-token")
        }), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("invalid_request", body.GetProperty("error").GetString());
    }

    // ---- Acceptance 7: AC-12 Discovery activation ----

    [Theory]
    [InlineData("/.well-known/openid-configuration")]
    [InlineData("/.well-known/oauth-authorization-server")]
    public async Task Discovery_AdvertisesOfflineAccessAndNothingElseNew(string path)
    {
        using var http = _fixture.CreateHttpClient();
        // This fixture explicitly configures an HTTP public discovery origin.
        http.BaseAddress = new Uri("http://localhost");
        var document = await http.GetFromJsonAsync<JsonElement>(path, TestContext.Current.CancellationToken);

        Assert.Equal(
            ["openid", "profile", "offline_access"],
            document.GetProperty("scopes_supported").EnumerateArray().Select(item => item.GetString()));
        // userinfo_endpoint is advertised with the delivered UserInfo read (#55); no other
        // declaration changed with AC-12.
        var origin = $"{http.BaseAddress!.Scheme}://{http.BaseAddress.Authority}";
        Assert.Equal($"{origin}/oauth2/userinfo", document.GetProperty("userinfo_endpoint").GetString());
        Assert.Equal(
            ["RS256"],
            document.GetProperty("id_token_signing_alg_values_supported").EnumerateArray()
                .Select(item => item.GetString()));
        var grants = document.GetProperty("grant_types_supported").EnumerateArray()
            .Select(item => item.GetString()).ToList();
        Assert.Contains("refresh_token", grants);
        Assert.Contains("authorization_code", grants);
    }

    // ---- Acceptance 8: the claims callback enrichment ----

    [Fact]
    public async Task Refresh_CarriesTheClaimsCallbackEnrichmentIntoTheNewAccessToken()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        const string callbackUrl = "https://claims.example.test/permissions";
        await RegisterCallbackAsync(seeded, callbackUrl);
        var callback = new RecordingCallbackService((_, _, _) => Task.FromResult(
            new List<Claim>
            {
                new(IdentityConstants.ClaimRole, "orders"),
                new("department", "fulfilment")
            }));
        using var host = _fixture.WithTestServices(services =>
            services.AddScoped<ICallbackService>(_ => callback));
        using var http = host.CreateClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);

        using var response = await http.PostAsync("/oauth2/token",
            RefreshForm(seeded.RefreshToken), TestContext.Current.CancellationToken);

        var body = await AssertPs15SuccessAsync(response, seeded);
        // Asked once, for the family's own account, at the registered URL.
        Assert.Equal((callbackUrl, seeded.AccountId.ToString()), Assert.Single(callback.Requests));
        var accessToken = new JwtSecurityTokenHandler().ReadJwtToken(body.AccessToken);
        Assert.Equal("orders", accessToken.Claims.Single(claim => claim.Type == IdentityConstants.ClaimRole).Value);
        Assert.Equal("fulfilment", accessToken.Claims.Single(claim => claim.Type == "department").Value);
        // The ID token keeps its own closed claim policy.
        var idToken = new JwtSecurityTokenHandler().ReadJwtToken(body.IdToken);
        Assert.DoesNotContain(idToken.Claims, claim => claim.Type is IdentityConstants.ClaimRole or "department");
    }

    [Fact]
    public async Task Refresh_AskTheCallbackAgainSoAWithdrawalOrFailureReachesTheNextToken()
    {
        var seeded = await SeedRedeemedFamilyAsync();
        const string callbackUrl = "https://claims.example.test/permissions";
        await RegisterCallbackAsync(seeded, callbackUrl);
        var current = new List<Claim> { new("department", "fulfilment") };
        var failing = false;
        var callback = new RecordingCallbackService((_, _, _) => failing
            ? throw new InvalidOperationException("The application's claims endpoint is down.")
            : Task.FromResult(current.ToList()));
        using var host = _fixture.WithTestServices(services =>
            services.AddScoped<ICallbackService>(_ => callback));
        using var http = host.CreateClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);
        var token = TestContext.Current.CancellationToken;

        using var first = await http.PostAsync("/oauth2/token", RefreshForm(seeded.RefreshToken), token);
        var firstBody = await AssertPs15SuccessAsync(first, seeded);
        Assert.Contains(ReadClaims(firstBody.AccessToken), claim => claim.Type == "department");

        // The application withdraws the claim: the next token no longer carries it.
        current.Clear();
        using var second = await http.PostAsync("/oauth2/token", RefreshForm(firstBody.RefreshToken), token);
        var secondBody = await AssertPs15SuccessAsync(second, seeded);
        Assert.DoesNotContain(ReadClaims(secondBody.AccessToken), claim => claim.Type == "department");

        // A failing callback costs the enrichment, never the rotation.
        current.Add(new Claim("department", "returns-later"));
        failing = true;
        using var third = await http.PostAsync("/oauth2/token", RefreshForm(secondBody.RefreshToken), token);
        var thirdBody = await AssertPs15SuccessAsync(third, seeded);
        Assert.DoesNotContain(ReadClaims(thirdBody.AccessToken), claim => claim.Type == "department");

        failing = false;
        using var fourth = await http.PostAsync("/oauth2/token", RefreshForm(thirdBody.RefreshToken), token);
        var fourthBody = await AssertPs15SuccessAsync(fourth, seeded);
        Assert.Equal("returns-later", ReadClaims(fourthBody.AccessToken)
            .Single(claim => claim.Type == "department").Value);

        // One request per rotation, always for the same account at the same URL.
        Assert.Equal(4, callback.Requests.Count);
        Assert.All(callback.Requests, request =>
            Assert.Equal((callbackUrl, seeded.AccountId.ToString()), request));
    }

    // ---- Seeding and helpers ----

    /// <summary>
    /// Stands in for the application's claims endpoint, so the HTTP contract of the refresh branch
    /// runs without outbound HTTP. <c>CallbackService</c> has its own tests for the HTTP part.
    /// </summary>
    private sealed class RecordingCallbackService(
        Func<string, string, CancellationToken, Task<List<Claim>>> respond) : ICallbackService
    {
        public List<(string CallbackUrl, string UserId)> Requests { get; } = [];

        public Task<List<Claim>> FetchExternalClaimsAsync(
            string callbackUrl,
            string userId,
            CancellationToken cancellationToken = default)
        {
            Requests.Add((callbackUrl, userId));
            return respond(callbackUrl, userId, cancellationToken);
        }
    }

    private async Task RegisterCallbackAsync(SeededFamily seeded, string callbackUrl)
    {
        using var scope = _fixture.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
        var app = await db.AppRegistrations.SingleAsync(row => row.Id == seeded.ApplicationId,
            TestContext.Current.CancellationToken);
        app.CallbackUrl = callbackUrl;
        app.CallbackExpiresAt = null;
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    private static List<Claim> ReadClaims(string jwt) =>
        new JwtSecurityTokenHandler().ReadJwtToken(jwt).Claims.ToList();

    private sealed record SeededFamily(
        string RefreshToken,
        Guid RootId,
        Guid SessionId,
        Guid AccountId,
        Guid ApplicationId);

    private sealed record Ps15Body(string AccessToken, string IdToken, string RefreshToken);

    private async Task<SeededFamily> SeedPublicFamilyAsync()
    {
        // Ordinary Public Code cannot issue a family. Start with the real committed
        // family shape, then seed the otherwise unreachable Public binding for this protocol test.
        var seeded = await SeedRedeemedFamilyAsync();
        using var scope = _fixture.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
        var app = await db.AppRegistrations.SingleAsync(row => row.Id == seeded.ApplicationId,
            TestContext.Current.CancellationToken);
        app.ClientType = OidcClientType.Public;
        app.AppSecretHash = string.Empty;
        app.AllowRefreshToken = true;
        app.IdentitySessionMaxAgeSeconds = 3600;
        app.AllowedScopes = OfflineScope;
        var other = await db.AppRegistrations.SingleAsync(row => row.AppId == OtherAppId,
            TestContext.Current.CancellationToken);
        other.ClientType = OidcClientType.Public;
        other.AppSecretHash = string.Empty;
        other.AllowRefreshToken = false;
        other.AllowedScopes = "openid";
        var root = await db.RefreshTokens.SingleAsync(row => row.Id == seeded.RootId,
            TestContext.Current.CancellationToken);
        root.Scope = OfflineScope;
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        return seeded;
    }

    /// <summary>
    /// Seeds the full interactive pipeline through the real endpoints: one code with
    /// <c>offline_access</c>, redeemed for the first token set, whose <c>refresh_token</c> names
    /// the committed family root.
    /// </summary>
    private async Task<SeededFamily> SeedRedeemedFamilyAsync(string username = Username)
    {
        var applicationId = await SeedAppAsync();
        using var scope = _fixture.Services.CreateScope();
        var dbContext = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();

        var credential = await dbContext.PasswordCredentials
            .AsNoTracking()
            .FirstOrDefaultAsync(row => row.Username == username, TestContext.Current.CancellationToken);
        Guid accountId;
        Guid credentialId;
        if (credential is not null)
        {
            // A test that deactivated the shared account must not poison the ones after it.
            var account = await dbContext.Accounts
                .SingleAsync(row => row.Id == credential.AccountId, TestContext.Current.CancellationToken);
            account.IsActive = true;
            await dbContext.SaveChangesAsync(TestContext.Current.CancellationToken);
            (accountId, credentialId) = (credential.AccountId, credential.Id);
        }
        else
        {
            accountId = Guid.NewGuid();
            credentialId = Guid.NewGuid();
            dbContext.Accounts.Add(new AccountEntity { Id = accountId, IsActive = true, CreatedAt = DateTimeOffset.UtcNow });
            dbContext.PasswordCredentials.Add(new PasswordCredentialEntity
            {
                Id = credentialId,
                AccountId = accountId,
                Username = username,
                PasswordHash = BCrypt.Net.BCrypt.HashPassword("rotation-user-secret"),
                CreatedAt = DateTimeOffset.UtcNow
            });
            await dbContext.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        dbContext.ChangeTracker.Clear();

        var sessions = scope.ServiceProvider.GetRequiredService<IIdentitySessionStore>();
        var codes = scope.ServiceProvider.GetRequiredService<IAuthorizationCodeStore>();
        var now = DateTimeOffset.UtcNow;
        var session = await sessions.CreateAsync(accountId, credentialId, now, TestContext.Current.CancellationToken);
        var creation = await codes.CreateAsync(
            session,
            new AuthorizationCodeBinding(applicationId, RedirectUri, OfflineScope, Nonce, Challenge),
            now,
            TestContext.Current.CancellationToken);

        using var http = _fixture.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = BasicHeader(AppId, AppSecret);
        using var response = await http.PostAsync("/oauth2/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = creation.Code,
            ["redirect_uri"] = RedirectUri,
            ["code_verifier"] = Verifier
        }), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        var refreshToken = body.GetProperty("refresh_token").GetString()!;

        var rootId = await QueryAsync(context => context.AuthorizationCodes.AsNoTracking()
            .Where(row => row.Id == creation.Id)
            .Select(row => row.RefreshFamilyId!.Value)
            .SingleAsync(TestContext.Current.CancellationToken));
        return new SeededFamily(refreshToken, rootId, session.Id, accountId, applicationId);
    }

    private async Task<Guid> SeedAppAsync()
    {
        using var scope = _fixture.Services.CreateScope();
        var dbContext = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
        foreach (var (appId, appSecret) in new[] { (AppId, AppSecret), (OtherAppId, OtherAppSecret) })
        {
            var application = await dbContext.AppRegistrations
                .FirstOrDefaultAsync(row => row.AppId == appId, TestContext.Current.CancellationToken);
            if (application is null)
            {
                application = new AppRegistrationEntity
                {
                    Id = Guid.NewGuid(),
                    AppId = appId,
                    AppSecretHash = BCrypt.Net.BCrypt.HashPassword(appSecret),
                    AppName = $"Rotation {appId}",
                    CreatedAt = DateTimeOffset.UtcNow
                };
                application.RedirectUris.Add(new() { Id = Guid.NewGuid(), AppRegistrationId = application.Id, Kind = RedirectUriKind.Redirect, CanonicalUri = RedirectUri });
                dbContext.AppRegistrations.Add(application);
            }

            application.IsActive = true;
            application.AppSecretHash = BCrypt.Net.BCrypt.HashPassword(appSecret);
            application.AudienceMode = AudienceMode.PerApplication;
            application.ClientType = OidcClientType.Confidential;
            application.AllowAuthorizationCode = true;
            application.AllowedScopes = OfflineScope;
            application.AllowRefreshToken = true;
            application.IdentitySessionMaxAgeSeconds = null;
        }

        await dbContext.SaveChangesAsync(TestContext.Current.CancellationToken);
        return await dbContext.AppRegistrations
            .AsNoTracking()
            .Where(row => row.AppId == AppId)
            .Select(row => row.Id)
            .SingleAsync(TestContext.Current.CancellationToken);
    }

    private static FormUrlEncodedContent RefreshForm(
        string refreshToken,
        bool withPostCredentials = false,
        params (string Name, string Value)[] extra)
    {
        var fields = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "refresh_token"),
            new("refresh_token", refreshToken)
        };
        if (withPostCredentials)
        {
            fields.Add(new KeyValuePair<string, string>("client_id", AppId));
            fields.Add(new KeyValuePair<string, string>("client_secret", AppSecret));
        }

        foreach (var (name, value) in extra)
        {
            fields.Add(new KeyValuePair<string, string>(name, value));
        }

        return new FormUrlEncodedContent(fields);
    }

    private async Task<Ps15Body> AssertPs15SuccessAsync(
        HttpResponseMessage response,
        SeededFamily seeded)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Contains("no-cache", response.Headers.Pragma.ToString(), StringComparison.Ordinal);

        var body = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        // PS-15: exactly these six members.
        Assert.Equal(
            new HashSet<string>(StringComparer.Ordinal)
            {
                "access_token", "token_type", "expires_in", "scope", "id_token", "refresh_token"
            },
            body.EnumerateObject().Select(property => property.Name).ToHashSet(StringComparer.Ordinal));
        Assert.Equal("Bearer", body.GetProperty("token_type").GetString());
        Assert.Equal(900, body.GetProperty("expires_in").GetInt64());
        Assert.Equal(OfflineScope, body.GetProperty("scope").GetString());
        var refreshToken = body.GetProperty("refresh_token").GetString()!;
        Assert.Equal(43, refreshToken.Length);
        Assert.All(refreshToken, character =>
            Assert.True(char.IsAsciiLetterOrDigit(character) || character is '-' or '_'));
        Assert.NotEqual(seeded.RefreshToken, refreshToken);

        var accessToken = body.GetProperty("access_token").GetString()!;
        var token = new JwtSecurityTokenHandler().ReadJwtToken(accessToken);
        Assert.Equal(JwtTokenService.AccessTokenType, token.Header.Typ);
        Assert.Equal(AppId, token.Audiences.Single());
        Assert.Equal(seeded.AccountId.ToString(), token.Claims.Single(claim => claim.Type == IdentityConstants.ClaimSubject).Value);
        Assert.Equal(seeded.SessionId.ToString(), token.Claims.Single(claim => claim.Type == JwtRegisteredClaimNames.Sid).Value);
        Assert.Equal(OfflineScope, token.Claims.Single(claim => claim.Type == "scope").Value);

        var idToken = new JwtSecurityTokenHandler().ReadJwtToken(body.GetProperty("id_token").GetString()!);
        Assert.Equal("JWT", idToken.Header.Typ);
        Assert.Equal(AppId, idToken.Audiences.Single());
        Assert.Equal(seeded.AccountId.ToString(), idToken.Claims.Single(claim => claim.Type == IdentityConstants.ClaimSubject).Value);
        Assert.Equal(seeded.SessionId.ToString(), idToken.Claims.Single(claim => claim.Type == JwtRegisteredClaimNames.Sid).Value);
        // The refresh variant omits the nonce and keeps the original authentication facts.
        Assert.DoesNotContain(idToken.Claims, claim => claim.Type == JwtRegisteredClaimNames.Nonce);
        Assert.Equal("pwd", idToken.Claims.Single(claim => claim.Type == JwtRegisteredClaimNames.Amr).Value);
        Assert.Equal(
            IdentityConstants.InteractiveIdTokenLifetimeSeconds,
            (idToken.ValidTo - idToken.IssuedAt).TotalSeconds);
        return new Ps15Body(accessToken, body.GetProperty("id_token").GetString()!, refreshToken);
    }

    private async Task AssertInvalidGrantAsync(
        HttpResponseMessage response,
        bool expectReplayAudit,
        Guid rootId)
    {
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
        Assert.Equal(InvalidGrantDescription, body.GetProperty("error_description").GetString());
        Assert.Equal(expectReplayAudit ? 1 : 0, (await GetReplayAuditsAsync(rootId)).Count);
    }

    private Task<List<RefreshTokenEntity>> GetFamilyAsync(Guid rootId) =>
        QueryAsync(async context => await context.RefreshTokens.AsNoTracking()
            .Where(row => row.FamilyId == rootId)
            .OrderBy(row => row.CreatedAt)
            .ToListAsync(TestContext.Current.CancellationToken));

    private Task<List<SharedSettingTestDatabase.SharedAuditRow>> GetReplayAuditsAsync(Guid rootId) =>
        QueryAsync(async context =>
            (await SharedSettingTestDatabase.LoadSharedAuditRowsAsync(
                    context, TestContext.Current.CancellationToken))
                .Where(row => row.TargetId == rootId.ToString("D") && row.Action == ReplayedAction)
                .ToList());

    private async Task<TResult> QueryAsync<TResult>(Func<IdentityDbContext, Task<TResult>> query)
    {
        using var scope = _fixture.Services.CreateScope();
        return await query(scope.ServiceProvider.GetRequiredService<IdentityDbContext>());
    }

    private async Task ExecuteAsync(Func<IdentityDbContext, Task> action)
    {
        using var scope = _fixture.Services.CreateScope();
        await action(scope.ServiceProvider.GetRequiredService<IdentityDbContext>());
    }

    private static AuthenticationHeaderValue BasicHeader(string appId, string appSecret) =>
        new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{appId}:{appSecret}")));
}
