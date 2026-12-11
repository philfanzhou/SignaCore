using System.Net.Http.Json;
using System.Security.Claims;
using Microsoft.Extensions.Logging;
using SignaCore.Database;

namespace SignaCore.Domain;

public interface ICallbackService
{
    Task<List<Claim>> FetchExternalClaimsAsync(
        string callbackUrl,
        string userId,
        CancellationToken cancellationToken = default);
}

public class CallbackService : ICallbackService
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<CallbackService> _logger;
    private readonly CallbackUrlValidator _urlValidator;
    private readonly CallbackClaimPolicy _claimPolicy;
    private const int TimeoutSeconds = IdentityConstants.CallbackTimeoutSeconds;

    private const int MaxClaimsPerType = 50;
    private const int MaxClaimValueLength = 256;

    public CallbackService(
        IHttpClientFactory httpClientFactory,
        ILogger<CallbackService> logger,
        CallbackUrlValidator urlValidator,
        CallbackClaimPolicy? claimPolicy = null)
    {
        _httpClientFactory = httpClientFactory;
        _logger = logger;
        _urlValidator = urlValidator;
        _claimPolicy = claimPolicy ?? CallbackClaimPolicy.Default;
    }

    public async Task<List<Claim>> FetchExternalClaimsAsync(
        string callbackUrl,
        string userId,
        CancellationToken cancellationToken = default)
    {
        var urlValidation = await _urlValidator.ValidateAsync(callbackUrl, cancellationToken);
        if (!urlValidation.IsValid)
        {
            _logger.LogWarning(
                "Callback URL validation failed: {Url}, Reason={Reason}",
                DescribeForLog(callbackUrl),
                urlValidation.ErrorMessage);
            return new List<Claim>();
        }

        try
        {
            using var client = _httpClientFactory.CreateClient("Callback");
            client.Timeout = TimeSpan.FromSeconds(TimeoutSeconds);

            var requestBody = new { user_id = userId };
            using var response = await client.PostAsJsonAsync(
                callbackUrl,
                requestBody,
                cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning(
                    "Callback request failed: {Url}, StatusCode: {StatusCode}",
                    DescribeForLog(callbackUrl),
                    response.StatusCode);
                return new List<Claim>();
            }

            var result = await response.Content.ReadFromJsonAsync<CallbackResponse>(
                cancellationToken);
            if (result == null)
            {
                return new List<Claim>();
            }

            var claims = new List<Claim>();

            if (result.Roles != null)
            {
                var validRoles = result.Roles
                    .Where(r => !string.IsNullOrWhiteSpace(r) && r.Length <= MaxClaimValueLength)
                    .Take(MaxClaimsPerType);
                foreach (var role in validRoles)
                {
                    claims.Add(new Claim(IdentityConstants.ClaimRole, role));
                }
                if (result.Roles.Count > MaxClaimsPerType)
                {
                    _logger.LogWarning("Callback returned too many roles ({Count}), truncated to {Max}", result.Roles.Count, MaxClaimsPerType);
                }
            }

            if (result.Permissions != null)
            {
                var validPermissions = result.Permissions
                    .Where(p => !string.IsNullOrWhiteSpace(p) && p.Length <= MaxClaimValueLength)
                    .Take(MaxClaimsPerType);
                foreach (var permission in validPermissions)
                {
                    claims.Add(new Claim(IdentityConstants.ClaimPermission, permission));
                }
                if (result.Permissions.Count > MaxClaimsPerType)
                {
                    _logger.LogWarning("Callback returned too many permissions ({Count}), truncated to {Max}", result.Permissions.Count, MaxClaimsPerType);
                }
            }

            if (result.CustomClaims != null)
            {
                foreach (var kvp in result.CustomClaims)
                {
                    // One read for both rules: the name is not one SignaCore writes itself, and
                    // the deployment admits it. Neither is relaxed by listing the name.
                    if (!_claimPolicy.IsAdmittedCustomClaimType(kvp.Key))
                    {
                        _logger.LogWarning("Callback returned disallowed claim type: {ClaimType}, skipping", kvp.Key);
                        continue;
                    }

                    if (string.IsNullOrWhiteSpace(kvp.Value) || kvp.Value.Length > MaxClaimValueLength)
                    {
                        _logger.LogWarning("Callback returned invalid claim value for {ClaimType}, skipping", kvp.Key);
                        continue;
                    }

                    claims.Add(new Claim(kvp.Key, kvp.Value));
                }
            }

            _logger.LogInformation(
                "Successfully retrieved {Count} extended claims from {Url}",
                claims.Count,
                DescribeForLog(callbackUrl));
            return claims;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (TaskCanceledException)
        {
            _logger.LogWarning("Callback request timed out: {Url}", DescribeForLog(callbackUrl));
            return new List<Claim>();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Callback request exception: {Url}", DescribeForLog(callbackUrl));
            return new List<Claim>();
        }
    }

    internal static string DescribeForLog(string callbackUrl)
    {
        if (!Uri.TryCreate(callbackUrl, UriKind.Absolute, out var uri))
        {
            return "<invalid>";
        }

        return $"{uri.Scheme}://{uri.Authority}";
    }
}

public record CallbackResponse
{
    public List<string>? Roles { get; set; }
    public List<string>? Permissions { get; set; }
    public Dictionary<string, string>? CustomClaims { get; set; }
}
