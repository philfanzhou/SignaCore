using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Host.Startup;
using Testcontainers.PostgreSql;
using Xunit;

namespace SignaCore.Tests.Integration;

[Collection(SqliteProcessState.CollectionName)]
[UsesProcessWideSqlitePoolClearing]
public sealed class EmbeddedFlowTests(IdentityServerFixture fixture) : IClassFixture<IdentityServerFixture>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Root = "/internal/embedded/v1/";
    private static string RandomValue() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
    private static string Hash(string value) =>
        WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private static async Task<JsonElement> Post(HttpClient client, string url, object body)
    {
        using var response = await client.PostAsJsonAsync(Root + url, body, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        return await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
    }

    [Theory]
    [InlineData("close")]
    [InlineData("replay")]
    [InlineData("sms")]
    [InlineData("cancel")]
    [InlineData("handoff")]
    [InlineData("race")]
    public async Task OnlyApprovedClientsIssueAndRevokeIndependentGrants(string scenario)
    {
        var sender = new FakeSmsSender();
        using var host = fixture.CreateSmsHost(sender);
        await VerifyAsync(host, sender, scenario);
    }

    [Fact]
    public async Task EmbeddedDatabaseContractTests_PostgreSql()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("RUN_SIGNACORE_DATABASE_CONTRACTS") == "true",
            "Enable the PostgreSQL contract matrix.");
        await using var pg = new PostgreSqlBuilder(
            Environment.GetEnvironmentVariable("SIGNACORE_POSTGRES_IMAGE") ?? "postgres:15-alpine").Build();
        await pg.StartAsync(Ct);
        var database = new DatabaseOptions
        {
            Provider = "PostgreSQL", ServerVersion = "15", ConnectionString = pg.GetConnectionString()
        };
        var folder = Directory.CreateTempSubdirectory("embedded-");
        try
        {
            var bootstrap = await InstallationTestSupport.PrepareCompletedInstallationAsync(
                folder.FullName, database, IdentityServerFixture.RootSecret,
                IdentityServerFixture.AdminUsername, IdentityServerFixture.AdminPassword);
            using var factory = new WebApplicationFactory<Program>();
            using var host = factory.WithWebHostBuilder(builder => builder.UseSetting("Bootstrap:FilePath", bootstrap));
            foreach (var scenario in new[] { "race", "handoff", "replay", "close", "cancel" })
            {
                host.Services.GetRequiredService<IConfiguration>()["Embedded:Enabled"] = "false";
                await VerifyAsync(host, new FakeSmsSender(), scenario);
            }
        }
        finally { folder.Delete(true); }
    }

    private static async Task VerifyAsync(WebApplicationFactory<Program> host, FakeSmsSender sender, string scenario)
    {
        using var scope = host.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<IdentityDbContext>();
        var config = host.Services.GetRequiredService<IConfiguration>();
        var secret = RandomValue();
        var app = new AppRegistrationEntity
        {
            Id = Guid.NewGuid(), AppId = "embedded-" + scenario, AppName = "Embedded tests",
            AppSecretHash = BCrypt.Net.BCrypt.HashPassword(secret, 4), CreatedAt = DateTimeOffset.UtcNow,
            ClientType = OidcClientType.Confidential, AudienceMode = AudienceMode.PerApplication,
            AllowRefreshToken = true, AllowedScopes = "openid profile offline_access"
        };
        if (scenario == "sms")
        {
            app.SmsLoginMode = SmsLoginMode.AutoProvision;
            app.SmsProfileKey = OAuthLoginSmsCodeTestSupport.ProfileKey;
        }
        db.AppRegistrations.Add(app);
        await db.SaveChangesAsync(Ct);
        HttpClient Client(string id)
        {
            var client = host.CreateClient(new() { BaseAddress = new Uri("https://localhost"), HandleCookies = false });
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.UTF8.GetBytes(id + ":" + secret)));
            return client;
        }
        using var client = Client(app.AppId);
        var verifier = RandomValue();
        var closer = RandomValue();
        var start = new
        {
            scope = app.AllowedScopes, nonce = RandomValue(), code_challenge_method = "S256",
            code_challenge = Hash(verifier), close_challenge = Hash(closer)
        };
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsJsonAsync(Root + "start", start, Ct)).StatusCode);
        config["Embedded:Enabled"] = "true";
        Assert.Equal(HttpStatusCode.NotFound, (await client.PostAsJsonAsync(Root + "start", start, Ct)).StatusCode);
        EmbeddedApproval Approval(Guid id) => new()
        {
            AppId = id, Password = scenario != "sms", Sms = scenario == "sms", Reason = "test", Version = Guid.NewGuid(),
            ApprovedAt = DateTimeOffset.UtcNow, OperatorId = Guid.NewGuid()
        };
        db.EmbeddedApprovals.Add(Approval(app.Id));
        await db.SaveChangesAsync(Ct);
        using var duplicate = new StringContent("""{"scope":"openid","scope":"profile"}""", Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsync(Root + "start", duplicate, Ct)).StatusCode);
        var initial = await Post(client, "start", start);
        var transaction = initial.GetProperty("transaction").GetString()!;
        var step = initial.GetProperty("step").GetString();
        var verify = new { transaction, step, action = "password", username = IdentityServerFixture.AdminUsername,
            password = IdentityServerFixture.AdminPassword };
        JsonElement authorized;
        if (scenario == "sms")
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(Root + "continue", verify, Ct)).StatusCode);
            var sent = await Post(client, "continue", new { transaction, step, action = "send_sms",
                phone = OAuthLoginSmsCodeTestSupport.NewPhone() });
            authorized = await Post(client, "continue", new { transaction, step = sent.GetProperty("step").GetString(),
                action = "verify_sms", otp = Assert.Single(sender.Calls).Code });
        }
        else authorized = await Post(client, "continue", verify);
        Assert.False(authorized.TryGetProperty("access_token", out _));
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(Root + "continue", verify, Ct)).StatusCode);
        var interaction = authorized.GetProperty("interaction_code").GetString();
        var exchange = new { transaction, interaction_code = interaction, code_verifier = verifier };
        Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(Root + "exchange",
            new { transaction, interaction_code = interaction, code_verifier = RandomValue() }, Ct)).StatusCode);

        if (scenario == "cancel")
        {
            Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsJsonAsync(Root + "close",
                new { transaction, close_secret = closer }, Ct)).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(Root + "exchange", exchange, Ct)).StatusCode);
            Assert.False(await db.EmbeddedTransactions.AnyAsync(x => x.AppId == app.Id && x.SessionId != null, Ct));
            return;
        }

        if (scenario == "race")
        {
            var results = await Task.WhenAll(client.PostAsJsonAsync(Root + "exchange", exchange, Ct),
                client.PostAsJsonAsync(Root + "exchange", exchange, Ct));
            Assert.Single(results, r => r.IsSuccessStatusCode);
            Assert.Single(results, r => r.StatusCode == HttpStatusCode.BadRequest);
        }
        else
        {
            var tokens = await Post(client, "exchange", exchange);
            Assert.True(tokens.TryGetProperty("id_token", out _));
            if (scenario == "handoff")
            {
                var target = new AppRegistrationEntity
                {
                    Id = Guid.NewGuid(), AppId = "target-" + scenario, AppName = "Handoff tests",
                    AppSecretHash = app.AppSecretHash, CreatedAt = DateTimeOffset.UtcNow,
                    ClientType = app.ClientType, AudienceMode = app.AudienceMode,
                    AllowRefreshToken = true, AllowedScopes = app.AllowedScopes
                };
                db.AppRegistrations.Add(target);
                db.EmbeddedApprovals.Add(Approval(target.Id));
                db.EmbeddedTrusts.Add(new EmbeddedTrust { SourceId = app.Id, TargetId = target.Id });
                await db.SaveChangesAsync(Ct);
                using var child = Client(target.AppId);
                var v = RandomValue();
                var challenge = await Post(child, "start", new { action = "handoff", scope = start.scope,
                    nonce = RandomValue(), start.code_challenge_method, code_challenge = Hash(v),
                    close_challenge = Hash(RandomValue()) });
                var reference = challenge.GetProperty("transaction").GetString();
                var request = new { request_ref = reference, subject_token = tokens.GetProperty("access_token").GetString() };
                var approval = await Post(client, "handoffs/approve", request);
                var accepted = await Post(child, "continue", new { transaction = reference,
                    step = challenge.GetProperty("step").GetString(), action = "accept_handoff",
                    ticket = approval.GetProperty("ticket").GetString() });
                await Post(child, "exchange", new { transaction = reference, code_verifier = v,
                    interaction_code = accepted.GetProperty("interaction_code").GetString() });
            }
            if (scenario == "replay")
            {
                Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(Root + "exchange", exchange, Ct)).StatusCode);
            }
            else
            {
                using var form = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "refresh_token", ["refresh_token"] = tokens.GetProperty("refresh_token").GetString()!
                });
                Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/oauth2/token", form, Ct)).StatusCode);
                config["Embedded:Enabled"] = "false";
                for (int i = 0; i < 2; i++)
                    Assert.Equal(HttpStatusCode.NoContent, (await client.PostAsJsonAsync(Root + "close",
                        new { transaction, close_secret = closer }, Ct)).StatusCode);
            }
        }
        var issued = await db.EmbeddedTransactions.AsNoTracking().Where(x => x.AppId == app.Id)
            .SingleAsync(Ct);
        Assert.True(issued.Closed);
        Assert.NotNull(issued.SessionId);
        var sessions = db.EmbeddedTransactions.Where(x => x.SessionId == issued.SessionId
            || x.SourceSessionId == issued.SessionId).Select(x => x.SessionId);
        Assert.Equal(scenario == "handoff" ? 2 : 1, await sessions.CountAsync(Ct));
        Assert.False(await db.RefreshTokens.AnyAsync(x => sessions.Contains(x.IdentitySessionId)
            && !x.IsRevoked && x.ConsumedAt == null, Ct));
    }
}
