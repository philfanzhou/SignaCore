using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using SignaCore.Domain;
using SignaCore.Domain.Keys;
using SignaCore.Domain.Services;
using SignaCore.Domain.Services.Sms;
using SignaCore.Domain.Validators;
using SignaCore.Host.Http;
using SignaCore.Host.Security;
using SignaCore.Host.Services;

namespace SignaCore.Host.Controllers;

[ApiController]
[Route("internal/embedded/v1")]
[Authorize(Policy = OAuthClientAuthenticationDefaults.Policy)]
[EnableRateLimiting(OidcRateLimitPolicies.Token)]
[ApiExplorerSettings(IgnoreApi = true)]
public sealed partial class EmbeddedController(
    IdentityDbContext db, IConfiguration configuration,
    IAppRegistrationRepository apps, IAccountRepository accounts,
    IPasswordCredentialRepository passwords, ILoginAttemptRepository attempts,
    IIdentityValidator passwordValidator, OidcLoginFailureRecorder failures,
    IAccountLoginInfoService loginInfo, IAuditService audit,
    ISmsAdmissionService admissions, IOtpService otp, IOtpRepository otps,
    IIdentitySessionStore sessions, IRefreshTokenFamilyStore families,
    IRefreshTokenRepository refresh, IInteractiveAccessTokenFactory accessTokens,
    IInteractiveIdTokenFactory idTokens, IKeyManager keys, JwtOptions jwt,
    ICallbackService callbacks, AdminIdentityOptions adminIdentity) : ControllerBase
{
    private static string RandomValue() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
    private static string Hash(string value) =>
        WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    private static bool RandomField(string value) =>
        value.Length == 43 && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');
    private static bool Has(Dictionary<string, string> fields, params string[] names) =>
        fields.Count == names.Length && names.All(fields.ContainsKey);
    private EmbeddedApproval approval = null!;

    private Task<EmbeddedApproval?> Policy(Guid appId, CancellationToken ct) =>
        db.EmbeddedApprovals.AsNoTracking().SingleOrDefaultAsync(a => a.AppId == appId, ct);

    private static bool SmsOpen(AppRegistrationEntity app) =>
        app.SmsLoginMode is SmsLoginMode.ManualApproval or SmsLoginMode.AutoProvision
        && !string.IsNullOrWhiteSpace(app.SmsProfileKey);
    private bool Approved(AppRegistrationEntity app) =>
        configuration.GetValue<bool>("Embedded:Enabled") && app.IsActive
        && app.ClientType == OidcClientType.Confidential
        && app.AudienceMode == AudienceMode.PerApplication && !string.IsNullOrEmpty(app.AppSecretHash)
        && !(app.CallbackExpiresAt < DateTimeOffset.UtcNow);
    private static bool Scope(AppRegistrationEntity app, string requested, out string canonical) =>
        OidcScopeValidator.TryValidateRequested(requested, OidcScopeValidator.ParseCanonical(app.AllowedScopes),
            app.AllowRefreshToken, out canonical);

    private IActionResult Invalid(string error = "invalid_request") => BadRequest(new { error });
    private IActionResult Expired() => Invalid("invalid_grant");

    [HttpPost("{operation}")]
    [HttpPost("handoffs/{operation}")]
    public async Task<IActionResult> Handle(string operation, CancellationToken ct)
    {
        var app = HttpContext.GetValidatedApp();
        if (app is null) return Unauthorized();
        var handoff = Request.Path.StartsWithSegments("/internal/embedded/v1/handoffs");
        if (handoff != (operation == "approve") || operation is not
            ("start" or "continue" or "exchange" or "close" or "approve")) return NotFound();
        if (operation != "close")
        {
            if (!Approved(app) || await Policy(app.Id, ct) is not { } current) return NotFound();
            approval = current;
        }
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        try
        {
            using var doc = await JsonDocument.ParseAsync(Request.Body,
                new JsonDocumentOptions { MaxDepth = 2 }, ct);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return Invalid();
            foreach (var p in doc.RootElement.EnumerateObject())
            {
                if (p.Value.ValueKind != JsonValueKind.String || p.Value.GetString() is not { Length: > 0 } s
                    || !fields.TryAdd(p.Name, s)) return Invalid();
            }
        }
        catch (JsonException) { return Invalid(); }

        if (operation == "start") return await Start(app, fields, ct);
        if (operation == "approve") return await Approve(app, fields, ct);
        if (!fields.TryGetValue("transaction", out var reference) || !RandomField(reference)) return Invalid();
        var digest = Hash(reference);
        if (operation == "close")
        {
            if (!Has(fields, "transaction", "close_secret") || !RandomField(fields["close_secret"])) return Invalid();
            return await Close(app.Id, digest, Hash(fields["close_secret"]), ct);
        }

        var now = DateTimeOffset.UtcNow;
        var row = await db.EmbeddedTransactions.AsNoTracking().SingleOrDefaultAsync(x =>
            x.Digest == digest && x.AppId == app.Id && x.Approval == approval.Version
            && !x.Closed && x.Expires > now, ct);
        if (row == null || !Scope(app, row.Scope, out _)) return Expired();
        return operation == "exchange"
            ? await Exchange(app, row, fields, ct)
            : await Continue(app, row, fields, ct);
    }

    private async Task<IActionResult> Start(AppRegistrationEntity app, Dictionary<string, string> f, CancellationToken ct)
    {
        bool handoff = f.GetValueOrDefault("action") == "handoff";
        if (!(handoff
            ? Has(f, "scope", "nonce", "code_challenge_method", "code_challenge", "close_challenge", "action")
            : Has(f, "scope", "nonce", "code_challenge_method", "code_challenge", "close_challenge"))
            || f["code_challenge_method"] != "S256" || !RandomField(f["code_challenge"])
            || !RandomField(f["close_challenge"]) || !RandomField(f["nonce"])
            || f["code_challenge"] == f["close_challenge"]) return Invalid();
        if (!Scope(app, f["scope"], out var scope)) return Invalid("invalid_scope");
        if (handoff && !await db.EmbeddedTrusts.AnyAsync(x => x.TargetId == app.Id, ct)) return Expired();
        if (!handoff && !approval.Password && !(approval.Sms && SmsOpen(app))) return NotFound();
        var reference = RandomValue();
        var step = RandomValue();
        var expires = DateTimeOffset.UtcNow.AddMinutes(5);
        var row = new EmbeddedTransaction
        {
            Digest = Hash(reference), Step = Hash(step), AppId = app.Id, Approval = approval.Version,
            Scope = scope, Nonce = f["nonce"], Challenge = f["code_challenge"], CloseChallenge = f["close_challenge"],
            Expires = expires, RetainUntil = expires, Ticket = handoff ? "pending" : null
        };
        db.EmbeddedTransactions.Add(row);
        await db.SaveChangesAsync(ct);
        return Next(app, row, reference, step, false);
    }

    private IActionResult Next(AppRegistrationEntity app, EmbeddedTransaction row, string reference, string step, bool failed)
    {
        string[] actions = row.Ticket != null ? ["accept_handoff"] :
            row.Phone != null ? ["verify_sms"] : !approval.Password ? ["send_sms"] :
            approval.Sms && SmsOpen(app) ? ["password", "send_sms"] : ["password"];
        return Ok(new
        {
            status = "challenge", transaction = reference, step, actions,
            expires_in = (int)Math.Ceiling((row.Expires - DateTimeOffset.UtcNow).TotalSeconds),
            error = failed ? "authentication_failed" : null
        });
    }
}
