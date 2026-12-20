using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using SignaCore.Domain;
using SignaCore.Domain.Keys;
using SignaCore.Domain.Services;

namespace SignaCore.Host.Services;

/// <summary>Constrained access-token exchange. Never creates a login or a refresh family.</summary>
public sealed class AccessTokenDelegation(
    IConfiguration configuration, IdentityDbContext database, IAppRegistrationRepository apps,
    IAccountRepository accounts, IKeyManager keys, JwtOptions jwt, ICallbackService callbacks,
    ILogger<AccessTokenDelegation> logger)
{
    public const string Grant = "urn:ietf:params:oauth:grant-type:token-exchange";
    public const string AccessToken = "urn:ietf:params:oauth:token-type:access_token";
    public bool Enabled => configuration.GetValue<bool>("Delegation:Enabled");
    public sealed record Issued(string Token, int Lifetime, string Scope);
    public sealed class Rule
    {
        public string Source { get; set; } = "";
        public string Target { get; set; } = "";
        public string Tenant { get; set; } = "";
        public string? RoleCallback { get; set; }
        public string Role { get; set; } = "";
        public string[] Scopes { get; set; } = [];
    }

    public static bool ValidForm(IFormCollection form) =>
        form.All(f => f.Value.Count == 1 && f.Key is "grant_type" or "subject_token"
            or "subject_token_type" or "requested_token_type" or "audience")
        && form["subject_token_type"] == AccessToken
        && (!form.ContainsKey("requested_token_type") || form["requested_token_type"] == AccessToken)
        && form["subject_token"].ToString().Length is > 0 and <= 16384
        && !string.IsNullOrWhiteSpace(form["audience"]);

    public async Task<Issued?> IssueAsync(AppRegistrationEntity source, string raw, string audience, CancellationToken ct)
    {
        if (!Enabled || source.ClientType != OidcClientType.Confidential || !source.IsActive
            || source.AppId == audience || audience == jwt.Audience
            || !Uri.TryCreate(jwt.Issuer, UriKind.Absolute, out var issuer) || issuer.Scheme != "https") return null;
        var rules = configuration.GetSection("Delegation:Rules").Get<Rule[]>() ?? [];
        var matches = rules.Where(r => r.Source == source.AppId && r.Target == audience).ToList();
        if (matches.Count != 1) return null;
        var rule = matches[0];
        if (string.IsNullOrWhiteSpace(rule.Tenant) || string.IsNullOrWhiteSpace(rule.Role)
            || rule.Role.Equals("admin", StringComparison.OrdinalIgnoreCase) || rule.Scopes.Length == 0
            || rule.Scopes.Any(s => string.IsNullOrWhiteSpace(s) || s.Any(char.IsWhiteSpace) || s.Contains('*'))) return null;

        var target = await apps.GetByAppIdAsync(audience, ct);
        if (target is not { IsActive: true, AudienceMode: AudienceMode.PerApplication }
            || target.AppId != audience || target.Id == source.Id
            || !Uri.TryCreate(rule.RoleCallback ?? target.CallbackUrl, UriKind.Absolute, out var callback) || callback.Scheme != "https"
            || !await database.AppExchangeTrusts.AsNoTracking().AnyAsync(t => t.AppRegistrationId == target.Id
                && t.SourceAppRegistrationId == source.Id && t.AllowDelegation, ct)) return null;

        await keys.RefreshKeysAsync(ct);
        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        JwtSecurityToken token;
        try
        {
            handler.ValidateToken(raw, new TokenValidationParameters
            {
                RequireSignedTokens = true, ValidateIssuerSigningKey = true, IssuerSigningKeys = keys.GetValidationKeys(),
                ValidTypes = [JwtTokenService.AccessTokenType], ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                ValidIssuer = jwt.Issuer, ValidAudience = JwtTokenService.ResolveAudience(source, jwt),
                IgnoreTrailingSlashWhenValidatingAudience = false, ClockSkew = TimeSpan.Zero
            }, out var validated);
            token = (JwtSecurityToken)validated;
        }
        catch (Exception e) when (e is SecurityTokenException or ArgumentException) { return null; }

        if (token.Audiences.Count() != 1 || token.Payload.ContainsKey("act")
            || !token.Payload.TryGetValue(IdentityConstants.ClaimSubject, out var sub) || sub is not string subject
            || !Guid.TryParse(subject, out var id)
            || !token.Payload.TryGetValue(IdentityConstants.ClaimClientId, out var client) || client as string != source.AppId
            || await accounts.GetByIdAsync(id, ct) is not { IsActive: true }) return null;
        List<Claim> claims;
        try { claims = await callbacks.FetchExternalClaimsAsync(callback.AbsoluteUri, subject, ct); }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            logger.LogWarning("Delegation callback unavailable for {Target}", rule.Target);
            return null;
        }
        if (!claims.Any(c => c.Type == IdentityConstants.ClaimRole && c.Value == rule.Role)) return null;

        var now = DateTime.UtcNow;
        int lifetime = Math.Min(300, (int)(token.ValidTo - now).TotalSeconds);
        if (lifetime < 1) return null;
        string scope = string.Join(' ', rule.Scopes.Distinct(StringComparer.Ordinal));
        var payload = new JwtPayload(jwt.Issuer, audience, [], now, now.AddSeconds(lifetime), now)
        {
            ["sub"] = subject, ["jti"] = Guid.NewGuid().ToString("N"), ["client_id"] = source.AppId,
            ["act"] = new Dictionary<string, string> { ["sub"] = source.AppId },
            ["role"] = rule.Role, ["tenant_id"] = rule.Tenant, ["scope"] = scope
        };
        var header = new JwtHeader(new SigningCredentials(keys.GetCurrentKey(), SecurityAlgorithms.RsaSha256))
            { ["typ"] = JwtTokenService.AccessTokenType };
        logger.LogInformation("Delegation granted from {Source} to {Target}", rule.Source, rule.Target);
        return new(handler.WriteToken(new JwtSecurityToken(header, payload)), lifetime, scope);
    }
}
