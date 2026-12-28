namespace SignaCore.Domain.Services;

/// <summary>
/// Bounds concurrent BCrypt work routed through this gate. Callers wait asynchronously for a
/// permit, so a burst on a gated path queues instead of saturating every thread-pool thread with
/// CPU-bound work. The permit-holding work still runs synchronously on the caller's continuation
/// thread; only the concurrency is capped.
/// <para>
/// Coverage is limited to the paths that inject and call the shared gate: password-grant
/// validation including its decoy verification, and gateway application-secret verification.
/// BCrypt calls elsewhere — for example password changes in <c>ProfileController</c>, callback
/// registration verification in <c>CallbackRegistrationController</c>, and password hashing in
/// admin or bootstrap flows — do not go through this gate.
/// </para>
/// </summary>
public sealed class BcryptWorkGate : IDisposable
{
    public static readonly int DefaultMaxConcurrency = Math.Max(1, Environment.ProcessorCount);

    private readonly SemaphoreSlim _semaphore;

    public BcryptWorkGate() : this(DefaultMaxConcurrency)
    {
    }

    public BcryptWorkGate(int maxConcurrency)
    {
        if (maxConcurrency < 1) throw new ArgumentOutOfRangeException(nameof(maxConcurrency));
        _semaphore = new SemaphoreSlim(maxConcurrency, maxConcurrency);
    }

    public async Task<T> RunAsync<T>(Func<T> work, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(work);
        await _semaphore.WaitAsync(cancellationToken);
        try
        {
            return work();
        }
        finally
        {
            _semaphore.Release();
        }
    }

    public void Dispose() => _semaphore.Dispose();
}
