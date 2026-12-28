using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;

namespace SignaCore.Domain.Keys;

public interface IKeyManager
{
    RsaSecurityKey GetCurrentKey();

    /// <summary>
    /// The key snapshot JwtBearer validates against: synchronous, purely in memory, and without a
    /// database round trip (every authenticated request calls it). It holds the same set of keys
    /// JWKS publishes; see <see cref="KeyManager.GetValidationKeys"/>.
    /// </summary>
    IReadOnlyList<SecurityKey> GetValidationKeys();

    /// <summary>
    /// Reconciles the in-memory signing and validation key ring with the shared database now.
    /// Explicit callers use it to adopt a key another instance rotated; it always reads the
    /// database and is never throttled.
    /// </summary>
    // Default keeps third-party/test implementations of the existing interface source-compatible;
    // the built-in database-backed manager overrides it with multi-instance synchronization.
    Task RefreshKeysAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

    /// <summary>
    /// The signing hot path's variant of <see cref="RefreshKeysAsync"/>: it reconciles only when
    /// the snapshot is older than the freshness TTL, so repeated signatures do not serialize on a
    /// database read. A key rotated by another instance is therefore adopted within one TTL.
    /// </summary>
    Task EnsureSigningKeyAsync(CancellationToken cancellationToken = default) => RefreshKeysAsync(cancellationToken);

    /// <summary>
    /// Reconciles the key ring only when the database's active key differs from this process's.
    /// Key-distribution reads use it so a rotation by another instance is published at once, while
    /// an unchanged ring costs one small lookup and no key decryption.
    /// </summary>
    Task SyncActiveKeyAsync(CancellationToken cancellationToken = default) => RefreshKeysAsync(cancellationToken);

    /// <summary>
    /// Refreshes the key ring bypassing the freshness TTL. Token validation paths call this once
    /// when an unknown <c>kid</c> is observed, so a key rotated by another instance is adopted
    /// immediately instead of waiting for the TTL to elapse. The built-in manager performs at most
    /// one forced refresh per short interval, so a flood of unrecognized key ids returns without
    /// touching the database.
    /// </summary>
    Task ForceRefreshKeysAsync(CancellationToken cancellationToken = default) => RefreshKeysAsync(cancellationToken);

    Task<IReadOnlyList<RsaSecurityKey>> GetValidKeysAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// The <c>IN-31</c> logout-hint validation set: the valid keys plus every key that expired
    /// within <see cref="IdentityConstants.LogoutHintRetiredKeyHours"/>, so a BFF holding a
    /// short-lived ID token signed by a just-retired key can still prepare logout. Same
    /// private-key admission as JWKS: a key that no longer decrypts here is never vouched for.
    /// </summary>
    // Default keeps third-party/test implementations of the existing interface source-compatible.
    Task<IReadOnlyList<RsaSecurityKey>> GetLogoutHintValidationKeysAsync(
        CancellationToken cancellationToken = default)
        => GetValidKeysAsync(cancellationToken);

    /// <summary>
    /// The synchronous <c>IN-31</c> logout-hint validation set from the in-memory public-key
    /// snapshot: unexpired keys plus keys that expired within
    /// <see cref="IdentityConstants.LogoutHintRetiredKeyHours"/>. No database round trip and no
    /// private-key decryption runs on this read path.
    /// </summary>
    IReadOnlyList<RsaSecurityKey> GetLogoutHintValidationKeys()
        => GetValidationKeys().OfType<RsaSecurityKey>().ToList();
    Task<bool> NeedsKeyRotationAsync(CancellationToken cancellationToken = default);
    Task RotateKeyAsync(CancellationToken cancellationToken = default);
    Task InitializationCompleted { get; }
}

/// <summary>
/// Why a new key pair is being generated. It exists so callers can be told apart by value rather
/// than by the wording of a log message.
/// </summary>
internal enum KeyGenerationReason
{
    /// <summary>No usable key exists in the database yet; this is the first generation.</summary>
    Initial,

    /// <summary>The current key is due for rotation.</summary>
    Rotation
}

/// <summary>
/// Lifecycle orchestration for the RSA signing keys: load or create the current key at startup,
/// rotate it when it is due, and expose the current key together with every valid public key for
/// JWKS.
/// <para>
/// Where the master key comes from is <see cref="IMasterKeyProvider"/>'s concern, and encrypting or
/// decrypting a private key is <see cref="IPrivateKeyProtector"/>'s — this class never touches any
/// key material itself.
/// </para>
/// </summary>
public class KeyManager : IKeyManager
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IPrivateKeyProtector _protector;
    private readonly ILogger<KeyManager> _logger;
    private readonly TaskCompletionSource<bool> _initializationTcs = new();
    private readonly object _keyLock = new();
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _refreshTtl;
    private readonly TimeSpan _forcedRefreshMinInterval;
    private long _lastRefreshTimestamp;
    private long _lastForcedRefreshTimestamp;
    private RsaSecurityKey? _currentKey;
    private DateTimeOffset _currentKeyExpiresAt;
    private IReadOnlyList<KeySnapshotEntry> _validationKeys = Array.Empty<KeySnapshotEntry>();
    private IReadOnlyList<KeySnapshotEntry> _logoutHintKeys = Array.Empty<KeySnapshotEntry>();

    // Filtered, read-only views of the snapshots above, cached together with the instant at
    // which the next included entry drops out. Steady-state reads return these lists without
    // allocating; a cache is invalidated whenever the snapshot or the current key changes, and
    // rebuilt only once an entry has expired.
    private IReadOnlyList<SecurityKey> _cachedValidationKeys = Array.Empty<SecurityKey>();
    private DateTimeOffset _validationKeysCacheValidUntil = DateTimeOffset.MinValue;
    private IReadOnlyList<RsaSecurityKey> _cachedLogoutHintKeys = Array.Empty<RsaSecurityKey>();
    private DateTimeOffset _logoutHintKeysCacheValidUntil = DateTimeOffset.MinValue;

    private readonly record struct KeySnapshotEntry(RsaSecurityKey Key, DateTimeOffset ExpiresAt);

    public Task InitializationCompleted => _initializationTcs.Task;

    public KeyManager(
        IServiceScopeFactory scopeFactory,
        IPrivateKeyProtector protector,
        ILogger<KeyManager> logger)
        : this(
            scopeFactory,
            protector,
            logger,
            TimeProvider.System,
            TimeSpan.FromSeconds(IdentityConstants.KeyRefreshTtlSeconds))
    {
    }

    internal KeyManager(
        IServiceScopeFactory scopeFactory,
        IPrivateKeyProtector protector,
        ILogger<KeyManager> logger,
        TimeProvider timeProvider,
        TimeSpan refreshTtl)
    {
        _scopeFactory = scopeFactory;
        _protector = protector;
        _logger = logger;
        _timeProvider = timeProvider;
        _refreshTtl = refreshTtl;
        _forcedRefreshMinInterval =
            TimeSpan.FromSeconds(IdentityConstants.KeyForcedRefreshMinIntervalSeconds);

        // Fire and forget: a constructor cannot await. Failures travel through _initializationTcs
        // to the `await keyManager.InitializationCompleted` in Program.cs, so a failed
        // initialization is a failed startup.
        _ = InitializeAsync();
    }

    private async Task InitializeAsync()
    {
        try
        {
            var (key, expiresAt) = await LoadOrCreateKeyAsync();
            SetCurrentKey(key, expiresAt);
            // The snapshot has to be refreshed before SetResult, or the first requests would see
            // an empty validation key set. Only the private variant, which does not await the TCS,
            // can be called here; the public GetValidKeysAsync would deadlock.
            await RefreshValidationKeysAsync();
            _initializationTcs.SetResult(true);
            _logger.LogInformation("KeyManager initialization completed");
        }
        catch (Exception ex)
        {
            _initializationTcs.SetException(ex);
            _logger.LogError(ex, "KeyManager initialization failed");
        }
    }

    public RsaSecurityKey GetCurrentKey()
    {
        // One read under one lock. The earlier shape null-checked outside the lock and read again
        // inside it, which left the reader to work out for themselves that there was no race.
        lock (_keyLock)
        {
            return _currentKey
                ?? throw new InvalidOperationException(
                    "KeyManager is not initialized yet. Await InitializationCompleted before calling this method.");
        }
    }

    private void SetCurrentKey(RsaSecurityKey key, DateTimeOffset expiresAt)
    {
        lock (_keyLock)
        {
            _currentKey = key;
            _currentKeyExpiresAt = expiresAt;
            InvalidateCachedKeyListsLocked();
        }
    }

    private void InvalidateCachedKeyListsLocked()
    {
        _validationKeysCacheValidUntil = DateTimeOffset.MinValue;
        _logoutHintKeysCacheValidUntil = DateTimeOffset.MinValue;
    }

    /// <summary>
    /// The resolver behind JwtBearer's <c>IssuerSigningKeyResolver</c>. It returns <b>every</b>
    /// unexpired key this instance knows about rather than only the current signing key: after a
    /// rotation, tokens signed by the previous key are still within their lifetime and JWKS still
    /// publishes them, so this service's own /api/profile/* must not be stricter than a downstream
    /// microservice. The JWT library matches by <c>kid</c>.
    /// <para>
    /// The snapshot is refreshed at initialization and at rotation, which makes it exactly as fresh
    /// as <see cref="GetCurrentKey"/> — a database read per request is not acceptable at this call
    /// rate. If the snapshot is unexpectedly empty, the current key is returned as a fallback so the
    /// service does not degrade into rejecting everything with 401.
    /// </para>
    /// <para>
    /// The snapshot holds public keys only: signature validation does not need a private key, and
    /// this field lives on a singleton for the lifetime of the process. The current signing key
    /// <see cref="_currentKey"/> still carries its private key and is merged into the result while
    /// it is unexpired, but that is the issuing key and has to stay resident anyway.
    /// </para>
    /// <para>
    /// Expiry is enforced at read time: an entry whose <c>ExpiresAt</c> has passed is dropped even
    /// when the snapshot has not been refreshed since, so a key that expires between refreshes is
    /// never published by JWKS or accepted by JWT validation/UserInfo.
    /// </para>
    /// </summary>
    public IReadOnlyList<SecurityKey> GetValidationKeys()
    {
        lock (_keyLock)
        {
            var now = _timeProvider.GetUtcNow();
            return now < _validationKeysCacheValidUntil
                ? _cachedValidationKeys
                : BuildValidationKeysLocked(now);
        }
    }

    private IReadOnlyList<SecurityKey> BuildValidationKeysLocked(DateTimeOffset now)
    {
        var keys = new List<SecurityKey>(_validationKeys.Count + 1);
        var validUntil = DateTimeOffset.MaxValue;
        var currentIncluded = false;
        foreach (var entry in _validationKeys)
        {
            if (entry.ExpiresAt <= now)
            {
                continue;
            }

            keys.Add(entry.Key);
            if (entry.ExpiresAt < validUntil)
            {
                validUntil = entry.ExpiresAt;
            }

            if (_currentKey is not null && entry.Key.KeyId == _currentKey.KeyId)
            {
                currentIncluded = true;
            }
        }

        // The current signing key must be in the validation set while it is unexpired. The
        // snapshot is only refreshed at initialization, at rotation, or when a read detects
        // staleness, and RotateKeyAsync calls SetCurrentKey before refreshing it: if that
        // refresh throws, _currentKey is already the new key while the snapshot is still the
        // old one. That snapshot is not empty, so the empty-snapshot fallback does not help,
        // and the service would reject every token it has just issued until the next rotation
        // (15 days) or a restart — with the exception swallowed into a single CleanupWorker log
        // line and every health check still green.
        if (_currentKey is not null && !currentIncluded && _currentKeyExpiresAt > now)
        {
            keys.Add(_currentKey);
        }

        // An unexpired current key is always in the result, either through a snapshot entry or
        // through the fallback above, so its expiry is a cache boundary as well.
        if (_currentKey is not null && _currentKeyExpiresAt > now && _currentKeyExpiresAt < validUntil)
        {
            validUntil = _currentKeyExpiresAt;
        }

        _cachedValidationKeys = keys.AsReadOnly();
        _validationKeysCacheValidUntil = validUntil;
        return _cachedValidationKeys;
    }

    /// <summary>
    /// The synchronous logout-hint validation set (<c>IN-31</c>) from the in-memory public-key
    /// snapshot: unexpired keys plus keys that expired within
    /// <see cref="IdentityConstants.LogoutHintRetiredKeyHours"/>. No database round trip and no
    /// private-key decryption runs here.
    /// </summary>
    public IReadOnlyList<RsaSecurityKey> GetLogoutHintValidationKeys()
    {
        lock (_keyLock)
        {
            var now = _timeProvider.GetUtcNow();
            return now < _logoutHintKeysCacheValidUntil
                ? _cachedLogoutHintKeys
                : BuildLogoutHintKeysLocked(now);
        }
    }

    private IReadOnlyList<RsaSecurityKey> BuildLogoutHintKeysLocked(DateTimeOffset now)
    {
        var cutoff = now.AddHours(-IdentityConstants.LogoutHintRetiredKeyHours);
        var keys = new List<RsaSecurityKey>(_logoutHintKeys.Count + 1);
        var validUntil = DateTimeOffset.MaxValue;
        var currentIncluded = false;
        foreach (var entry in _logoutHintKeys)
        {
            if (entry.ExpiresAt <= cutoff)
            {
                continue;
            }

            keys.Add(entry.Key);
            // The moving cutoff drops this entry when it reaches ExpiresAt + the IN-31 window.
            var expiresOutAt = entry.ExpiresAt.AddHours(IdentityConstants.LogoutHintRetiredKeyHours);
            if (expiresOutAt < validUntil)
            {
                validUntil = expiresOutAt;
            }

            if (_currentKey is not null && entry.Key.KeyId == _currentKey.KeyId)
            {
                currentIncluded = true;
            }
        }

        // The fallback admits the current signing key only while it is unexpired; the
        // snapshot itself already carries retired keys within the IN-31 window.
        if (_currentKey is not null && !currentIncluded && _currentKeyExpiresAt > now)
        {
            keys.Add(_currentKey);
        }

        if (_currentKey is not null && _currentKeyExpiresAt > now && _currentKeyExpiresAt < validUntil)
        {
            validUntil = _currentKeyExpiresAt;
        }

        _cachedLogoutHintKeys = keys.AsReadOnly();
        _logoutHintKeysCacheValidUntil = validUntil;
        return _cachedLogoutHintKeys;
    }

    private async Task RefreshValidationKeysAsync(CancellationToken cancellationToken = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var keyRepo = scope.ServiceProvider.GetRequiredService<ISecurityKeyRepository>();
        var validEntities = await keyRepo.GetValidKeysAsync(cancellationToken);
        var hintEntities = await keyRepo.GetLogoutHintKeysAsync(cancellationToken);

        // Validation only needs public keys. LoadKeysWithExpiry returns keys that carry their
        // private half (whether decryption succeeds doubles as the admission test for "does this
        // instance still hold this key"; see the comments on LoadKeysWithExpiry), so only the public
        // part goes into the snapshot — that field is long-lived on a singleton, and there is no
        // reason for private key material to stay resident in it.
        var publicOnlyKeys = ToPublicOnlyEntries(LoadKeysWithExpiry(validEntities), out var validKeyIds);

        // The logout-hint snapshot additionally carries keys that expired within the IN-31 window.
        // Entries already in the valid snapshot are reused; filter the entities before decrypting
        // so only the additional retired keys are decrypted (still through the same admission test).
        var logoutHintKeys = new List<KeySnapshotEntry>(publicOnlyKeys);
        var cutoff = _timeProvider.GetUtcNow().AddHours(-IdentityConstants.LogoutHintRetiredKeyHours);
        var additionalHintEntities = hintEntities
            .Where(entity => entity.ExpiresAt > cutoff && !validKeyIds.Contains(entity.KeyId))
            .ToList();
        foreach (var (key, expiresAt) in LoadKeysWithExpiry(additionalHintEntities))
        {
            var publicKey = ToPublicOnlyKey(key);
            key.Rsa?.Dispose();
            logoutHintKeys.Add(new KeySnapshotEntry(publicKey, expiresAt));
        }

        var now = _timeProvider.GetUtcNow();
        lock (_keyLock)
        {
            // The previous snapshot is deliberately not disposed: concurrent requests may still
            // hold a reference handed out by GetValidationKeys, and disposing it would make
            // validation throw ObjectDisposedException mid-flight. Rotation happens once every 15
            // days, so the GC can have it.
            _validationKeys = publicOnlyKeys;
            _logoutHintKeys = logoutHintKeys;
            BuildValidationKeysLocked(now);
            BuildLogoutHintKeysLocked(now);
        }

        Volatile.Write(ref _lastRefreshTimestamp, _timeProvider.GetTimestamp());
    }

    private static List<KeySnapshotEntry> ToPublicOnlyEntries(
        List<(RsaSecurityKey Key, DateTimeOffset ExpiresAt)> keys,
        out HashSet<string?> keyIds)
    {
        keyIds = new HashSet<string?>(StringComparer.Ordinal);
        var publicOnlyKeys = new List<KeySnapshotEntry>(keys.Count);
        foreach (var (key, expiresAt) in keys)
        {
            publicOnlyKeys.Add(new KeySnapshotEntry(ToPublicOnlyKey(key), expiresAt));
            if (key.KeyId is not null)
            {
                keyIds.Add(key.KeyId);
            }

            // The private key copy is finished with here; do not wait for the GC finalizer.
            key.Rsa?.Dispose();
        }

        return publicOnlyKeys;
    }

    private bool IsSnapshotFresh()
    {
        var last = Volatile.Read(ref _lastRefreshTimestamp);
        return last != 0 && _timeProvider.GetElapsedTime(last) < _refreshTtl;
    }

    private bool IsForcedRefreshThrottled()
    {
        var last = Volatile.Read(ref _lastForcedRefreshTimestamp);
        return last != 0 && _timeProvider.GetElapsedTime(last) < _forcedRefreshMinInterval;
    }

    /// <summary>
    /// Copies a key into a public-key-only <see cref="RsaSecurityKey"/>.
    /// <see cref="RSA.ImportParameters"/> is used instead of <c>new RsaSecurityKey(RSAParameters)</c>
    /// because the latter leaves the <c>Rsa</c> property null, which makes <c>JwksMapper.ToJwk</c>
    /// throw and breaks the expectation callers have that the property is usable.
    /// </summary>
    private static RsaSecurityKey ToPublicOnlyKey(RsaSecurityKey key)
    {
        var publicRsa = RSA.Create();
        publicRsa.ImportParameters(key.Rsa!.ExportParameters(includePrivateParameters: false));
        return new RsaSecurityKey(publicRsa) { KeyId = key.KeyId };
    }

    public async Task<IReadOnlyList<RsaSecurityKey>> GetValidKeysAsync(
        CancellationToken cancellationToken = default)
    {
        await _initializationTcs.Task.WaitAsync(cancellationToken);
        using var scope = _scopeFactory.CreateScope();
        var keyRepo = scope.ServiceProvider.GetRequiredService<ISecurityKeyRepository>();
        return LoadKeysWithExpiry(await keyRepo.GetValidKeysAsync(cancellationToken))
            .Select(entry => entry.Key)
            .ToList();
    }

    /// <inheritdoc cref="IKeyManager.GetLogoutHintValidationKeysAsync"/>
    public async Task<IReadOnlyList<RsaSecurityKey>> GetLogoutHintValidationKeysAsync(
        CancellationToken cancellationToken = default)
    {
        await _initializationTcs.Task.WaitAsync(cancellationToken);
        using var scope = _scopeFactory.CreateScope();
        var keyRepo = scope.ServiceProvider.GetRequiredService<ISecurityKeyRepository>();
        return LoadKeysWithExpiry(await keyRepo.GetLogoutHintKeysAsync(cancellationToken))
            .Select(entry => entry.Key)
            .ToList();
    }

    /// <inheritdoc />
    public Task RefreshKeysAsync(CancellationToken cancellationToken = default) =>
        RefreshKeysCoreAsync(force: true, throttle: false, cancellationToken);

    /// <inheritdoc />
    public Task EnsureSigningKeyAsync(CancellationToken cancellationToken = default) =>
        RefreshKeysCoreAsync(force: false, throttle: false, cancellationToken);

    /// <inheritdoc />
    public Task ForceRefreshKeysAsync(CancellationToken cancellationToken = default) =>
        RefreshKeysCoreAsync(force: true, throttle: true, cancellationToken);

    /// <inheritdoc />
    public async Task SyncActiveKeyAsync(CancellationToken cancellationToken = default)
    {
        await _initializationTcs.Task.WaitAsync(cancellationToken);
        using (var probe = _scopeFactory.CreateScope())
        {
            var activeKey = await probe.ServiceProvider.GetRequiredService<ISecurityKeyRepository>()
                .GetActiveKeyAsync(cancellationToken);
            if (activeKey is not null
                && string.Equals(GetCurrentKey().KeyId, activeKey.KeyId, StringComparison.Ordinal)
                && !HasExpiredSnapshotEntries())
            {
                return;
            }
        }

        await RefreshKeysCoreAsync(force: true, throttle: false, cancellationToken);
    }

    /// <summary>
    /// Whether the validation snapshot still contains an entry that has reached its
    /// <c>ExpiresAt</c>. The held current key is deliberately not checked: once it has expired
    /// the read-time filter already drops it, and treating it as a stale snapshot would make a
    /// rotation-overdue instance reload the whole ring on every JWKS request. The logout-hint
    /// snapshot deliberately carries retired keys within its window, so it is not included in
    /// this staleness check either.
    /// </summary>
    private bool HasExpiredSnapshotEntries()
    {
        var now = _timeProvider.GetUtcNow();
        lock (_keyLock)
        {
            foreach (var entry in _validationKeys)
            {
                if (entry.ExpiresAt <= now)
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Reconciles this process with the database-backed key ring. The asynchronous gate prevents a
    /// burst of requests carrying the same newly-rotated <c>kid</c> from all decrypting and replacing
    /// the same key material concurrently. The signing hot path passes <paramref name="force"/> as
    /// false: the freshness check then runs before the gate (and again inside it), so a recent
    /// snapshot returns without touching the semaphore or the database. Throttled forced refreshes
    /// additionally have their own minimum interval: a request that arrives inside that window
    /// returns without touching the database, so attacker-chosen unknown <c>kid</c> values cannot
    /// force a full key-ring reload per token validation.
    /// </summary>
    private async Task RefreshKeysCoreAsync(bool force, bool throttle, CancellationToken cancellationToken)
    {
        await _initializationTcs.Task.WaitAsync(cancellationToken);
        if (!force && IsSnapshotFresh())
        {
            return;
        }

        if (throttle && IsForcedRefreshThrottled())
        {
            return;
        }

        await _refreshLock.WaitAsync(cancellationToken);
        try
        {
            if (!force && IsSnapshotFresh())
            {
                return;
            }

            if (throttle && IsForcedRefreshThrottled())
            {
                return;
            }

            if (throttle)
            {
                // Record the attempt before the first I/O so concurrent forced refreshes waiting
                // on the gate observe the window even if this refresh fails.
                Volatile.Write(ref _lastForcedRefreshTimestamp, _timeProvider.GetTimestamp());
            }

            using var scope = _scopeFactory.CreateScope();
            var keyRepo = scope.ServiceProvider.GetRequiredService<ISecurityKeyRepository>();
            var activeKey = await keyRepo.GetActiveKeyAsync(cancellationToken);

            if (activeKey is not null &&
                !string.Equals(GetCurrentKey().KeyId, activeKey.KeyId, StringComparison.Ordinal))
            {
                SetCurrentKey(LoadKeyFromEntity(activeKey), activeKey.ExpiresAt);
                _logger.LogInformation(
                    "Adopted signing key {KeyId} created by another service instance",
                    activeKey.KeyId);
            }

            await RefreshValidationKeysAsync(cancellationToken);
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    /// <summary>
    /// Reads every unexpired key from the database. It does not await
    /// <see cref="InitializationCompleted"/>, so the initialization flow itself can call it.
    /// <para>
    /// It <b>must</b> go through private key decryption (<see cref="LoadKeyFromEntity"/>) rather
    /// than read the plaintext <c>PublicKeyModulus</c> / <c>PublicKeyExponent</c> columns directly:
    /// whether decryption succeeds doubles as the admission test for "does this instance still hold
    /// this private key". Once the master key changes, a key protected by the previous master key no
    /// longer decrypts here — and that private key may well still be in someone else's hands, so its
    /// public key must not keep appearing in JWKS, which would amount to vouching for them. A key
    /// that does not decrypt is logged as a Warning and skipped.
    /// </para>
    /// <para>
    /// <b>Ownership contract</b>: every call constructs brand new <see cref="RsaSecurityKey"/>
    /// instances; nothing is reused or cached, so the caller owns them exclusively and may dispose
    /// them (<see cref="RefreshValidationKeysAsync"/> relies on exactly that). Adding a cache here
    /// later would require changing that disposal too, or JWKS requests would hit
    /// <see cref="ObjectDisposedException"/>.
    /// </para>
    /// </summary>
    private List<(RsaSecurityKey Key, DateTimeOffset ExpiresAt)> LoadKeysWithExpiry(
        IEnumerable<SecurityKeyEntity> keyEntities)
    {
        var keys = new List<(RsaSecurityKey Key, DateTimeOffset ExpiresAt)>();
        foreach (var entity in keyEntities)
        {
            try
            {
                keys.Add((LoadKeyFromEntity(entity), entity.ExpiresAt));
            }
            catch (CryptographicException ex)
            {
                _logger.LogWarning(ex, "Failed to load key {KeyId}, skipping", entity.KeyId);
            }
        }

        return keys;
    }

    /// <summary>
    /// The rotation window: a key enters it once less than half of its total lifetime remains
    /// (SPEC AC-FR-04/05).
    /// <para>
    /// <see cref="NeedsKeyRotationAsync"/> and <see cref="RotateKeyAsync"/> must share this single
    /// decision. They once used different thresholds — "already expired" for the former and "less
    /// than half remaining" for the latter — so rotation could only ever happen <b>after</b> a key
    /// had expired. JWKS publishes unexpired keys only (<c>GetValidKeysAsync</c> filters on
    /// <c>ExpiresAt &gt; now</c>), so between the moment a key expired and the next CleanupWorker
    /// tick (up to one cleanup interval) JWKS returned an empty array: downstream microservices had no public key at
    /// all and every token failed validation, while this service kept signing with the expired key
    /// still held in memory.
    /// </para>
    /// </summary>
    private static bool IsInRotationWindow(SecurityKeyEntity key, DateTimeOffset utcNow) =>
        key.ExpiresAt <= utcNow.AddDays(IdentityConstants.KeyRotationDays / 2.0);

    public async Task<bool> NeedsKeyRotationAsync(CancellationToken cancellationToken = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var keyRepo = scope.ServiceProvider.GetRequiredService<ISecurityKeyRepository>();
        var keyEntity = await keyRepo.GetLatestKeyAsync(cancellationToken);

        if (keyEntity == null) return true;

        return IsInRotationWindow(keyEntity, DateTimeOffset.UtcNow);
    }

    public async Task RotateKeyAsync(CancellationToken cancellationToken = default)
    {
        await _initializationTcs.Task.WaitAsync(cancellationToken);
        await _refreshLock.WaitAsync(cancellationToken);
        try
        {
            using var scope = _scopeFactory.CreateScope();
            var keyRepo = scope.ServiceProvider.GetRequiredService<ISecurityKeyRepository>();
            var unitOfWork = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();

            var existingKey = await keyRepo.GetActiveKeyAsync(cancellationToken);

            if (existingKey != null && !IsInRotationWindow(existingKey, DateTimeOffset.UtcNow))
            {
                _logger.LogDebug("Active key still has sufficient lifetime, skipping rotation");
                return;
            }

            _logger.LogInformation("Rotating RSA key pair");

            // Deactivate every IsActive row rather than only the one GetActiveKeyAsync returns:
            // that one filters on expiry and returns null once the key has expired, which would
            // leave the old row at IsActive=true forever and out of reach of
            // RemoveExpiredInactiveAsync. No SaveChanges here — this is committed together with the
            // insert of the new key below, so there is never a moment with zero active keys.
            var deactivatedCount = await keyRepo.DeactivateAllActiveAsync(cancellationToken);

            var (rotatedKey, rotatedExpiresAt) = await GenerateAndSaveKeyAsync(
                keyRepo,
                unitOfWork,
                KeyGenerationReason.Rotation,
                cancellationToken);
            SetCurrentKey(rotatedKey, rotatedExpiresAt);

            // The deactivation only reaches the database in that SaveChanges above, so this log
            // line has to wait until the commit has succeeded: a failed commit must not leave behind
            // a "deactivated N key(s)" record of something that was in fact rolled back.
            if (deactivatedCount > 0)
            {
                _logger.LogInformation("Deactivated {Count} previously active key(s)", deactivatedCount);
            }

            await RefreshValidationKeysAsync(cancellationToken);
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private async Task<(RsaSecurityKey Key, DateTimeOffset ExpiresAt)> LoadOrCreateKeyAsync(
        CancellationToken cancellationToken = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var keyRepo = scope.ServiceProvider.GetRequiredService<ISecurityKeyRepository>();
        var unitOfWork = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        var keyEntity = await keyRepo.GetActiveKeyAsync(cancellationToken);

        if (keyEntity == null)
        {
            return await GenerateAndSaveKeyAsync(
                keyRepo,
                unitOfWork,
                KeyGenerationReason.Initial,
                cancellationToken);
        }

        try
        {
            _logger.LogInformation("Loaded RSA key from database, KeyId: {KeyId}", keyEntity.KeyId);
            return (LoadKeyFromEntity(keyEntity), keyEntity.ExpiresAt);
        }
        catch (CryptographicException ex)
        {
            _logger.LogError(ex,
                "Failed to decrypt the stored RSA signing key. Startup is failing closed; no key " +
                "was deactivated, generated, or replaced.");

            throw new CryptographicException(
                "The stored RSA signing key could not be decrypted with the configured master key. " +
                "Restore the bootstrap file that belongs to this database. Replacing the key " +
                "without rewrapping protected data is not supported.",
                ex);
        }
    }

    private async Task<(RsaSecurityKey Key, DateTimeOffset ExpiresAt)> GenerateAndSaveKeyAsync(
        ISecurityKeyRepository keyRepo,
        IUnitOfWork unitOfWork,
        KeyGenerationReason reason,
        CancellationToken cancellationToken = default)
    {
        _logger.LogInformation("Generating new RSA key pair: Reason={Reason}", reason);

        using var rsa = RSA.Create(2048);
        var parameters = rsa.ExportParameters(true);

        var (encryptedKey, salt) = _protector.Protect(rsa.ExportPkcs8PrivateKey());

        var keyEntity = new SecurityKeyEntity
        {
            Id = Guid.NewGuid(),
            KeyId = Guid.NewGuid().ToString(),
            PublicKeyExponent = Convert.ToBase64String(parameters.Exponent!),
            PublicKeyModulus = Convert.ToBase64String(parameters.Modulus!),
            EncryptedPrivateKeyParams = encryptedKey,
            EncryptionSalt = salt,
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(IdentityConstants.KeyRotationDays),
            IsActive = true
        };

        await keyRepo.AddAsync(keyEntity, cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);

        _logger.LogInformation("RSA private key encrypted and saved, KeyId: {KeyId}", keyEntity.KeyId);

        var newRsa = RSA.Create();
        newRsa.ImportParameters(parameters);
        return (new RsaSecurityKey(newRsa) { KeyId = keyEntity.KeyId }, keyEntity.ExpiresAt);
    }

    private RsaSecurityKey LoadKeyFromEntity(SecurityKeyEntity entity)
    {
        var pkcs8PrivateKey = _protector.Unprotect(
            entity.EncryptedPrivateKeyParams,
            entity.EncryptionSalt);

        var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(pkcs8PrivateKey, out _);

        return new RsaSecurityKey(rsa) { KeyId = entity.KeyId };
    }
}
