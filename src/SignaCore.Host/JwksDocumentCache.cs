using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace SignaCore.Host;

/// <summary>
/// The rendered JWKS document together with its entity tag. The caller regenerates it only when
/// the key set changes, so repeated requests reuse one serialized payload and one ETag instead of
/// re-reading or re-exporting keys.
/// </summary>
public sealed record JwksDocument(string Json, string ETag);

/// <summary>
/// Caches the serialized JWKS produced from the in-memory public-key snapshot. The cache is keyed
/// by the ordered key identifiers: a rotation changes the identifier set and the next read rebuilds
/// the document; every other read returns the cached bytes. Thread-safe for concurrent requests.
/// </summary>
public sealed class JwksDocumentCache
{
    private static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web);

    private readonly object _sync = new();
    private string? _keySignature;
    private JwksDocument? _document;

    public JwksDocument Get(IReadOnlyList<RsaSecurityKey> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        var signature = string.Join('|', keys.Select(key => key.KeyId));
        lock (_sync)
        {
            if (_document is not null && string.Equals(_keySignature, signature, StringComparison.Ordinal))
            {
                return _document;
            }

            var jwks = keys.Select(JwksMapper.ToJwk).ToList();
            var json = JsonSerializer.Serialize(new { keys = jwks }, SerializerOptions);
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(json));
            var etag = $"\"{Convert.ToHexString(hash).ToLowerInvariant()}\"";
            _document = new JwksDocument(json, etag);
            _keySignature = signature;
            return _document;
        }
    }

    /// <summary>
    /// Whether an <c>If-None-Match</c> header value matches the current entity tag. Handles the
    /// wildcard, weak validators, and comma-separated lists as RFC 9110 requires for a GET.
    /// </summary>
    public static bool MatchesIfNoneMatch(string? ifNoneMatch, string etag)
    {
        if (string.IsNullOrWhiteSpace(ifNoneMatch))
        {
            return false;
        }

        foreach (var candidate in ifNoneMatch.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (candidate == "*")
            {
                return true;
            }

            var normalized = candidate.StartsWith("W/", StringComparison.Ordinal) ? candidate[2..] : candidate;
            if (string.Equals(normalized, etag, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
