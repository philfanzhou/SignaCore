using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Domain.Services;
using SignaCore.Domain.Services.Sms;
using SignaCore.Host.Models;

namespace SignaCore.Host.Services;

public sealed class BrowserSessionBootstrap(IdentityDbContext db, TimeProvider time,
    IIdentitySessionStore sessions, ISmsAdmissionService sms, ILogger<BrowserSessionBootstrap> log)
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromSeconds(60);
    internal static string Digest(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(value)));

    internal static Task<bool> AllowedAsync(IdentityDbContext db, Guid source, Guid? target, CancellationToken ct) =>
        (from trust in db.BrowserSessionTrusts
         join caller in db.AppRegistrations on trust.SourceId equals caller.Id
         join client in db.AppRegistrations on trust.TargetId equals client.Id
         where caller.Id == source && !db.EmbeddedApprovals.Any(a => a.AppId == source || a.AppId == client.Id)
            && caller.IsActive && caller.ClientType == OidcClientType.Confidential
            && client.Id != source && client.IsActive && client.AllowAuthorizationCode
            && (target == null || client.Id == target)
         select trust).AnyAsync(ct);

    public Task<bool> EnabledAsync(Guid source, CancellationToken ct) => AllowedAsync(db, source, null, ct);

    internal async Task<string?> IssueAsync(Guid source, TokenRequest request, TokenIssuanceOutcome outcome,
        CancellationToken ct)
    {
        Guid? credential = request.GrantType switch
        {
            IdentityConstants.GrantTypePassword => outcome.PasswordCredentialId,
            IdentityConstants.GrantTypeSms => outcome.SmsUserLoginId,
            _ => null
        };
        if (!outcome.IsSuccess || credential == null ||
            request.BrowserChallenge is not { Length: 64 } challenge || !challenge.All(char.IsAsciiHexDigit))
            return null;

        try
        {
            if (!await EnabledAsync(source, ct)) return null;
            var now = time.GetUtcNow();
            var cutoff = now - Lifetime;
            await db.BrowserSessionTickets.Where(t => t.AuthTime <= cutoff).ExecuteDeleteAsync(ct);
            var ticket = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            db.BrowserSessionTickets.Add(new BrowserSessionTicket
            {
                Digest = Digest(ticket), Challenge = challenge, AuthTime = now,
                SourceId = source, AccountId = outcome.Account.Id, CredentialId = credential.Value,
                Sms = request.GrantType == IdentityConstants.GrantTypeSms
            });
            await db.SaveChangesAsync(ct);
            return ticket;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The interactive grant has already committed. Never retry password or OTP.
            log.LogWarning("Browser session ticket unavailable ({FailureType})", ex.GetType().Name);
            return null;
        }
    }

    internal Task<Guid?> ConsumeAsync(string ticket, string proof, Guid? previous, CancellationToken ct) =>
        db.ExecuteTransactionalAsync<Guid?>(async (transaction, token) =>
        {
            var now = time.GetUtcNow();
            var digest = Digest(ticket);
            var challenge = Digest(proof);
            var query = db.BrowserSessionTickets.Where(t => t.Digest == digest && t.Challenge == challenge);
            var row = await query.AsNoTracking().SingleOrDefaultAsync(token);
            if (row == null || row.AuthTime > now || now - row.AuthTime >= Lifetime ||
                await query.ExecuteDeleteAsync(token) != 1 || !await EnabledAsync(row.SourceId, token) ||
                !await db.Accounts.AnyAsync(a => a.Id == row.AccountId && a.IsActive, token))
                return null;

            if (row.Sms)
            {
                var source = await db.AppRegistrations.AsNoTracking().SingleAsync(a => a.Id == row.SourceId, token);
                if (!await sms.IsSessionAdmittedAsync(source.Id, source.SmsLoginMode, row.CredentialId, token))
                    return null;
            }

            if (previous.HasValue) await RevokeAsync(previous.Value, token);
            var session = row.Sms
                ? await sessions.CreateSmsAsync(row.AccountId, row.CredentialId, row.AuthTime, token)
                : await sessions.CreateAsync(row.AccountId, row.CredentialId, row.AuthTime, token);
            session.BrowserSourceId = row.SourceId;
            await db.SaveChangesAsync(token);
            await transaction.CommitAsync(token);
            return session.Id;
        }, ct);

    internal async Task<bool> RevokeAsync(Guid id, CancellationToken ct)
    {
        if (!await db.IdentitySessions.AnyAsync(s => s.Id == id && s.BrowserSourceId != null, ct)) return false;
        await sessions.RevokeAsync(id, IdentitySessionRevocationReason.Logout, time.GetUtcNow(), ct);
        return true;
    }
}
