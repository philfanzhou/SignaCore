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

public sealed partial class EmbeddedController
{
    private async Task<IActionResult> Exchange(AppRegistrationEntity app, EmbeddedTransaction row,
        Dictionary<string, string> f, CancellationToken ct)
    {
        if (!Has(f, "transaction", "interaction_code", "code_verifier")
            || f["code_verifier"] is not { Length: >= 43 and <= 128 } verifier
            || !verifier.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.' or '~')) return Invalid();
        if (Hash(verifier) != row.Challenge || Hash(f["interaction_code"]) != row.Code
            || row.AccountId is not Guid id || row.CredentialId is not Guid credential
            || row.AuthTime is not DateTimeOffset authTime) return Expired();

        if (row.SessionId != null)
        {
            await Close(app.Id, row.Digest, row.CloseChallenge, ct);
            return Expired();
        }

        List<Claim> claims = [];
        if (!string.IsNullOrWhiteSpace(app.CallbackUrl))
        {
            try { claims = await callbacks.FetchExternalClaimsAsync(app.CallbackUrl, id.ToString(), ct); }
            catch (Exception) when (!ct.IsCancellationRequested)
            {
                return StatusCode(503, new { error = "temporarily_unavailable" });
            }
        }
        await keys.EnsureSigningKeyAsync(ct);
        var key = keys.GetCurrentKey();
        return await db.ExecuteTransactionalAsync<IActionResult>(async (tx, token) =>
        {
            if (row.SourceSessionId != null && !await SourceActive(row, token)) return Expired();
            var now = DateTimeOffset.UtcNow;
            var retain = now.AddDays(IdentityConstants.InteractiveRefreshFamilyLifetimeDays + 1);
            if (await db.EmbeddedTransactions.Where(x => x.Digest == row.Digest && x.Code == row.Code
                && x.Expires > now && !x.Closed && x.SessionId == null)
                .ExecuteUpdateAsync(u => u.SetProperty(x => x.RetainUntil, retain), token) != 1)
            {
                await RevokeGrant(row.Digest, token);
                await tx.CommitAsync(token);
                return Expired();
            }

            var policy = await apps.ReadPolicyForFamilyWriteAsync(app.Id, token);
            if (policy == null || !Approved(policy) || (await Policy(app.Id, token))?.Version != row.Approval
                || policy.CallbackUrl != app.CallbackUrl || policy.AppSecretHash != app.AppSecretHash
                || !Scope(policy, row.Scope, out _) || !await CredentialValid(policy, row, token)
                || await accounts.GetByIdAsync(id, token) is not { IsActive: true } account
                || row.Expires <= DateTimeOffset.UtcNow) return Expired();
            var session = row.Sms
                ? await sessions.CreateSmsAsync(id, credential, authTime, token)
                : await sessions.CreateAsync(id, credential, authTime, token);
            var name = await InteractiveSessionAuthMethodRules.ResolveNameAsync(passwords, session.AuthMethod, id, token);
            var admin = await BootstrapAdministrator.IsAccountAsync(id, adminIdentity, accounts, token);
            var enrichment = new List<Claim>(claims);
            if (admin && !enrichment.Any(c => c.Type == IdentityConstants.ClaimRole
                && c.Value.Equals(IdentityConstants.BootstrapAdministratorRole, StringComparison.OrdinalIgnoreCase)))
                enrichment.Add(new Claim(IdentityConstants.ClaimRole, IdentityConstants.BootstrapAdministratorRole));
            var display = string.IsNullOrWhiteSpace(account.Nickname) ? name : account.Nickname;
            if (accessTokens.Create(new InteractiveAccessTokenDescriptor(id, app.AppId, session.Id, session.AuthMethod,
                    row.Scope, display, account.Nickname, enrichment, app.ClientType), key, now)
                    is not InteractiveAccessTokenResult.Issued access
                || idTokens.Create(new InteractiveIdTokenDescriptor(id, app.AppId, session.Id, session.AuthMethod,
                    row.Scope, row.Nonce, session.AuthTime, name, account.Nickname, app.ClientType, admin), key, now)
                    is not InteractiveIdTokenResult.Issued identity)
                return StatusCode(500, new { error = "server_error" });

            var response = new Dictionary<string, object>
            {
                ["access_token"] = access.AccessToken, ["token_type"] = "Bearer", ["id_token"] = identity.IdToken,
                ["expires_in"] = (int)(access.ExpiresAt - now).TotalSeconds, ["scope"] = row.Scope
            };
            if (OidcScopeValidator.ParseCanonical(row.Scope).Contains(OidcScopeValidator.OfflineAccess))
            {
                var root = await families.CreateRootAsync(new RefreshFamilyRootDescriptor(
                    id, app.AppId, session.Id, row.Scope, session.AuthTime), now, token);
                response["refresh_token"] = root.RefreshToken;
            }
            await db.EmbeddedTransactions.Where(x => x.Digest == row.Digest)
                .ExecuteUpdateAsync(u => u.SetProperty(x => x.SessionId, session.Id)
                    .SetProperty(x => x.Nonce, string.Empty), token);
            await audit.RecordLoginAsync(id, id.ToString(), "embedded_login", "embedded_issued",
                HttpContext.GetClientIp(), HttpContext.GetUserAgent(), null, app.AppId,
                HttpContext.GetCorrelationId(), cancellationToken: token);
            await db.SaveChangesAsync(token);
            await tx.CommitAsync(token);
            return Ok(response);
        }, ct);
    }

    private async Task<IActionResult> Close(Guid app, string digest, string challenge, CancellationToken ct)
    {
        await db.ExecuteTransactionalAsync(async (tx, token) =>
        {
            if (await db.EmbeddedTransactions.AnyAsync(x => x.Digest == digest
                && x.AppId == app && x.CloseChallenge == challenge, token))
                await RevokeGrant(digest, token);
            await tx.CommitAsync(token);
        }, ct);
        return NoContent();
    }

    private async Task RevokeGrant(string digest, CancellationToken ct)
    {
        var grants = db.EmbeddedTransactions.Where(x => x.Digest == digest);
        if (await grants.Where(x => !x.Closed).ExecuteUpdateAsync(u => u.SetProperty(x => x.Closed, true), ct) == 0)
            return;
        if (await grants.Select(x => x.SessionId).SingleAsync(ct) is not Guid sid) return;
        var children = db.EmbeddedTransactions.Where(x => x.SourceSessionId == sid);
        await children.ExecuteUpdateAsync(u => u.SetProperty(x => x.Closed, true), ct);
        var ids = await children.Where(x => x.SessionId != null).Select(x => x.SessionId!.Value).ToListAsync(ct);
        ids.Add(sid);
        foreach (var id in ids.Order())
        {
            if (await sessions.LockAsync(id, ct) != null)
                await sessions.RevokeAsync(id, IdentitySessionRevocationReason.Logout, DateTimeOffset.UtcNow, ct);
            await refresh.RevokeBySessionAsync(id, ct);
        }
        await db.SaveChangesAsync(ct);
    }

    // Serialize parent closure with ticket acceptance and child creation. One hop only.
    private async Task<bool> SourceActive(EmbeddedTransaction target, CancellationToken ct)
    {
        if (target.SourceSessionId is not Guid sid) return false;
        var source = db.EmbeddedTransactions.Where(x => x.SessionId == sid && !x.Closed
            && x.SourceSessionId == null && x.AccountId == target.AccountId);
        if (await source.ExecuteUpdateAsync(u => u.SetProperty(x => x.Closed, false), ct) != 1) return false;
        var session = await sessions.LockAsync(sid, ct);
        if (IdentitySessionStore.Classify(session, DateTimeOffset.UtcNow) != IdentitySessionState.Active) return false;
        var row = await source.AsNoTracking().SingleAsync(ct);
        var app = await apps.ReadPolicyForFamilyWriteAsync(row.AppId, ct);
        return app != null && Approved(app) && row.Approval == (await Policy(app.Id, ct))?.Version
            && await CredentialValid(app, row, ct)
            && await db.EmbeddedTrusts.AnyAsync(x => x.SourceId == row.AppId && x.TargetId == target.AppId, ct);
    }

    private async Task<IActionResult> Approve(AppRegistrationEntity app, Dictionary<string, string> f, CancellationToken ct)
    {
        if (!Has(f, "request_ref", "subject_token") || !RandomField(f["request_ref"])) return Invalid();
        await keys.EnsureSigningKeyAsync(ct);
        JwtSecurityToken subject;
        try
        {
            new JwtSecurityTokenHandler { MapInboundClaims = false }.ValidateToken(f["subject_token"],
                new TokenValidationParameters
                {
                    RequireSignedTokens = true, ValidateIssuerSigningKey = true,
                    IssuerSigningKeys = keys.GetValidationKeys(), ValidTypes = [JwtTokenService.AccessTokenType],
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256], ValidIssuer = jwt.Issuer,
                    ValidAudience = JwtTokenService.ResolveAudience(app, jwt),
                    IgnoreTrailingSlashWhenValidatingAudience = false, ClockSkew = TimeSpan.Zero
                }, out var validated);
            subject = (JwtSecurityToken)validated;
        }
        catch (Exception e) when (e is SecurityTokenException or ArgumentException) { return Expired(); }

        if (subject.Audiences.Count() != 1 || subject.Payload.ContainsKey("act")
            || subject.Payload.GetValueOrDefault("client_id") as string != app.AppId
            || !Guid.TryParse(subject.Subject, out var account)
            || !Guid.TryParse(subject.Payload.GetValueOrDefault("sid") as string, out var sid)) return Expired();
        var source = await db.EmbeddedTransactions.AsNoTracking().SingleOrDefaultAsync(x =>
            x.SessionId == sid && x.AppId == app.Id && x.AccountId == account && !x.Closed, ct);
        if (source == null) return Expired();
        var digest = Hash(f["request_ref"]);
        return await db.ExecuteTransactionalAsync<IActionResult>(async (tx, token) =>
        {
            var target = await db.EmbeddedTransactions.AsNoTracking()
                .SingleOrDefaultAsync(x => x.Digest == digest && x.Ticket == "pending" && !x.Closed, token);
            if (target == null || target.AppId == app.Id) return Expired();
            target.SourceSessionId = sid;
            target.AccountId = account;
            if (!await SourceActive(target, token)) return Expired();
            var policy = await apps.ReadPolicyForFamilyWriteAsync(target.AppId, token);
            if (policy == null || !Approved(policy) || (await Policy(target.AppId, token))?.Version != target.Approval
                || !await CredentialValid(policy, source, token)
                || !await db.Accounts.AnyAsync(x => x.Id == account && x.IsActive, token)) return Expired();
            var ticket = RandomValue();
            var ticketHash = Hash(ticket);
            var now = DateTimeOffset.UtcNow;
            var expires = new[] { target.Expires, now.AddSeconds(30), new DateTimeOffset(subject.ValidTo) }.Min();
            if (expires <= now || await db.EmbeddedTransactions.Where(x => x.Digest == digest
                && !x.Closed && x.Ticket == "pending" && x.Step != null)
                .ExecuteUpdateAsync(u => u.SetProperty(x => x.Ticket, ticketHash)
                    .SetProperty(x => x.SourceSessionId, sid).SetProperty(x => x.AccountId, account)
                    .SetProperty(x => x.CredentialId, source.CredentialId).SetProperty(x => x.Sms, source.Sms)
                    .SetProperty(x => x.AuthTime, source.AuthTime).SetProperty(x => x.Expires, expires)
                    .SetProperty(x => x.CredentialVersion, source.CredentialVersion), token) != 1) return Expired();
            await tx.CommitAsync(token);
            return Ok(new { ticket, expires_in = (int)Math.Ceiling((expires - now).TotalSeconds) });
        }, ct);
    }
}
