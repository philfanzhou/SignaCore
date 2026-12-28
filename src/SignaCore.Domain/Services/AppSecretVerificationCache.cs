using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace SignaCore.Domain.Services;

/// <summary>
/// A bounded, short-lived cache of successful (appId, HMAC(appSecret)) verifications, each bound to
/// the secret hash it was verified against. A hit lets a repeated request skip BCrypt; the caller
/// still reads the live registration, so deactivation, callback expiry and secret rotation take
/// effect at once. The raw secret is never stored, only an HMAC under a per-process random key.
/// Failed verifications are never cached, and <see cref="Invalidate"/> clears an application's
/// entries when its secret or registration changes.
/// </summary>
public sealed class AppSecretVerificationCache
{
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromSeconds(30);
    public const int DefaultMaxEntries = 1024;

    private readonly byte[] _hmacKey = RandomNumberGenerator.GetBytes(32);
    private readonly ConcurrentDictionary<string, CacheEntry> _entries = new(StringComparer.Ordinal);
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _ttl;
    private readonly int _maxEntries;

    private sealed record CacheEntry(string AppId, string SecretHash, DateTimeOffset ExpiresAt);

    public AppSecretVerificationCache()
        : this(TimeProvider.System, DefaultTtl, DefaultMaxEntries)
    {
    }

    internal AppSecretVerificationCache(TimeProvider timeProvider, TimeSpan ttl, int maxEntries)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);
        if (ttl <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(ttl));
        if (maxEntries < 1) throw new ArgumentOutOfRangeException(nameof(maxEntries));
        _timeProvider = timeProvider;
        _ttl = ttl;
        _maxEntries = maxEntries;
    }

    /// <summary>Returns the secret hash this credential pair was last verified against, or null.</summary>
    public string? TryGetVerifiedHash(string appId, string appSecret)
    {
        var key = BuildKey(appId, appSecret);
        if (_entries.TryGetValue(key, out var entry))
        {
            if (entry.ExpiresAt > _timeProvider.GetUtcNow())
            {
                return entry.SecretHash;
            }

            _entries.TryRemove(new KeyValuePair<string, CacheEntry>(key, entry));
        }

        return null;
    }

    public void Store(string appId, string appSecret, string secretHash)
    {
        ArgumentNullException.ThrowIfNull(secretHash);
        var now = _timeProvider.GetUtcNow();
        if (_entries.Count >= _maxEntries)
        {
            foreach (var pair in _entries)
            {
                if (pair.Value.ExpiresAt <= now)
                {
                    _entries.TryRemove(pair);
                }
            }

            if (_entries.Count >= _maxEntries)
            {
                _entries.Clear();
            }
        }

        _entries[BuildKey(appId, appSecret)] = new CacheEntry(appId, secretHash, now + _ttl);
    }

    /// <summary>Drops every cached verification for one application (secret rotation, disable, delete).</summary>
    public void Invalidate(string appId)
    {
        foreach (var pair in _entries)
        {
            if (string.Equals(pair.Value.AppId, appId, StringComparison.Ordinal))
            {
                _entries.TryRemove(pair);
            }
        }
    }

    private string BuildKey(string appId, string appSecret)
    {
        var payload = Encoding.UTF8.GetBytes(appId + "\n" + appSecret);
        return appId + ":" + Convert.ToHexString(HMACSHA256.HashData(_hmacKey, payload));
    }
}
