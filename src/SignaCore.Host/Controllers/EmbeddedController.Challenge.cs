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
    private async Task<IActionResult> Continue(AppRegistrationEntity app, EmbeddedTransaction row,
        Dictionary<string, string> f, CancellationToken ct)
    {
        if (!f.TryGetValue("step", out var step) || !RandomField(step)
            || !f.TryGetValue("action", out var action)) return Invalid();
        string? phone = null;
        bool allowed = action switch
        {
            "accept_handoff" => row.SourceSessionId != null && Has(f, "transaction", "step", "action", "ticket")
                && row.Ticket == Hash(f["ticket"]),
            "password" => approval.Password && row.Ticket == null && row.Phone == null
                && Has(f, "transaction", "step", "action", "username", "password")
                && f["username"].Length <= IdentityConstants.MaxUsernameLength && f["password"].Length <= 1024,
            "send_sms" => approval.Sms && row.Ticket == null && row.Phone == null && SmsOpen(app)
                && Has(f, "transaction", "step", "action", "phone")
                && MainlandChinaPhoneNumber.TryNormalize(f["phone"], out phone),
            "verify_sms" => approval.Sms && row.Phone != null && SmsOpen(app) && Has(f, "transaction", "step", "action", "otp")
                && f["otp"].Length == 6 && f["otp"].All(char.IsAsciiDigit),
            _ => false
        };
        if (!allowed) return Invalid();

        // Reserve this step before doing password work or making an external delivery.
        var expected = Hash(step);
        var now = DateTimeOffset.UtcNow;
        if (await db.EmbeddedTransactions.Where(x => x.Digest == row.Digest && x.Step == expected
            && !x.Closed && x.Expires > now && x.Attempts < 5)
            .ExecuteUpdateAsync(u => u.SetProperty(x => x.Step, (string?)null)
                .SetProperty(x => x.Attempts, x => x.Attempts + 1), ct) != 1) return Expired();

        async Task<IActionResult> Retry(bool failed)
        {
            if (row.Attempts >= 4) return Expired();
            var next = RandomValue();
            var nextHash = Hash(next);
            if (await db.EmbeddedTransactions.Where(x => x.Digest == row.Digest && !x.Closed && x.Code == null)
                .ExecuteUpdateAsync(u => u.SetProperty(x => x.Step, nextHash).SetProperty(x => x.Phone, row.Phone)
                    .SetProperty(x => x.CredentialVersion, row.CredentialVersion), ct) != 1) return Expired();
            return Next(app, row, f["transaction"], next, failed);
        }

        LoginAttemptChange? attempt = null;
        OtpVerificationChange? consumption = null;
        if (action == "password")
        {
            var username = f["username"].Trim();
            if (username.Length == 0) return Invalid();
            var result = await validators.GetValidator(IdentityConstants.GrantTypePassword).ValidateAsync(
                new ValidationRequest { Username = username, Password = f["password"], CancellationToken = ct });
            if (!result.IsSuccess || result.Account == null || result.PasswordCredentialId == null)
            {
                await failures.RecordAsync(result.LoginAttemptChange, username, "Authentication failed", app.AppId,
                    HttpContext.GetClientIp(), HttpContext.GetUserAgent(), HttpContext.GetCorrelationId(), ct);
                return await Retry(true);
            }
            var credential = db.PasswordCredentials.Local.Single(x => x.Id == result.PasswordCredentialId);
            row.CredentialId = credential.Id;
            row.CredentialVersion = Hash(credential.PasswordHash);
            row.AccountId = result.Account.Id;
            attempt = result.LoginAttemptChange;
        }
        else if (action == "send_sms")
        {
            row.Phone = phone!;
            var eligible = await admissions.EvaluateSendEligibilityAsync(app.Id, app.SmsLoginMode, phone!, ct);
            if (eligible.Decision == SmsSendEligibility.Eligible
                && await otp.TrySendAsync(app.Id, phone!, app.SmsProfileKey!, ct) == OtpSendOutcome.Sent)
            {
                var sent = db.Otps.Local.Single(o => o.AppRegistrationId == app.Id && o.Phone == phone);
                row.CredentialVersion = Hash(sent.CodeMac);
                await db.SaveChangesAsync(ct);
            }
            return await Retry(false);
        }
        else if (action == "verify_sms")
        {
            var proof = await otp.VerifyAsync(app.Id, row.Phone!, f["otp"], ct);
            if (proof.Change == null || row.CredentialVersion != Hash(proof.Change.ExpectedCodeMac))
                return await Retry(true);
            if (!proof.IsVerified || proof.Change.Kind != OtpVerificationChangeKind.Consume)
            {
                await OtpVerificationChangeApplier.ApplyAsync(proof.Change, otps, ct);
                await db.SaveChangesAsync(ct);
                return await Retry(true);
            }
            consumption = proof.Change;
        }

        return await db.ExecuteTransactionalAsync<IActionResult>(async (tx, token) =>
        {
            var policy = await apps.ReadPolicyForFamilyWriteAsync(app.Id, token);
            if (policy == null || !Approved(policy) || (await Policy(app.Id, token))?.Version != row.Approval
                || !Scope(policy, row.Scope, out _)) return Expired();
            var instant = DateTimeOffset.UtcNow;
            if (consumption != null)
            {
                if (!SmsOpen(policy) || policy.SmsProfileKey != app.SmsProfileKey
                    || !await OtpVerificationChangeApplier.ApplyAsync(consumption, otps, token)) return Expired();
                var user = await admissions.FindOrStageLoginIdentityAsync(app.Id, policy.SmsLoginMode,
                    row.Phone!, instant, token);
                if (user == null) return Expired();
                await db.SaveChangesAsync(token);
                row.Sms = true;
                row.CredentialId = user.UserLoginId;
                row.AccountId = user.AccountId;
                row.CredentialVersion = null;
            }
            if (row.AccountId is not Guid id || await accounts.GetByIdAsync(id, token) is not { IsActive: true } account
                || !await CredentialValid(policy, row, token)) return Expired();
            if (row.SourceSessionId != null && !await SourceActive(row, token)) return Expired();
            var code = RandomValue();
            var digest = Hash(code);
            var expires = new[] { instant.AddSeconds(60), row.Expires }.Min();
            var authTime = row.AuthTime ?? instant;
            if (await db.EmbeddedTransactions.Where(x => x.Digest == row.Digest && !x.Closed && x.Code == null
                && x.Expires > instant && x.SessionId == null)
                .ExecuteUpdateAsync(u => u.SetProperty(x => x.Code, digest).SetProperty(x => x.AccountId, id)
                    .SetProperty(x => x.CredentialId, row.CredentialId).SetProperty(x => x.Sms, row.Sms)
                    .SetProperty(x => x.CredentialVersion, row.CredentialVersion).SetProperty(x => x.Phone, (string?)null)
                    .SetProperty(x => x.AuthTime, authTime).SetProperty(x => x.Ticket, (string?)null)
                    .SetProperty(x => x.Expires, expires), token) != 1) return Expired();
            if (attempt != null) await LoginAttemptChangeApplier.ApplyAsync(attempt, attempts, token);
            if (row.SourceSessionId == null)
                await loginInfo.UpdateAsync(account, HttpContext.GetClientIp(),
                    row.Sms ? IdentityConstants.AuthMethodSms : IdentityConstants.AuthMethodPassword, token);
            await audit.RecordLoginAsync(id, id.ToString(), "embedded_login", "login_success",
                HttpContext.GetClientIp(), HttpContext.GetUserAgent(), null, app.AppId,
                HttpContext.GetCorrelationId(), cancellationToken: token);
            await db.SaveChangesAsync(token);
            await tx.CommitAsync(token);
            return Ok(new { status = "authorized", transaction = f["transaction"], interaction_code = code,
                expires_in = (int)Math.Ceiling((expires - instant).TotalSeconds) });
        }, ct);
    }

    private async Task<bool> CredentialValid(AppRegistrationEntity app, EmbeddedTransaction row, CancellationToken ct)
    {
        if (row.CredentialId is not Guid id) return false;
        if (await Policy(app.Id, ct) is not { } current) return false;
        if (row.Sms) return current.Sms && SmsOpen(app)
            && await db.UserLogins.AnyAsync(x => x.Id == id && x.AccountId == row.AccountId, ct)
            && await admissions.IsSessionAdmittedAsync(app.Id, app.SmsLoginMode, id, ct);
        var hash = await db.PasswordCredentials.AsNoTracking().Where(x => x.Id == id && x.AccountId == row.AccountId)
            .Select(x => x.PasswordHash).SingleOrDefaultAsync(ct);
        return current.Password && hash != null && Hash(hash) == row.CredentialVersion;
    }
}
