namespace SignaCore.Domain.Services;

/// <summary>
/// Bounds the number of BCrypt verifications and hashes that run at the same time. Callers wait
/// asynchronously for a permit, so a login burst queues instead of saturating every thread-pool
/// thread with CPU-bound work. The permit-holding work still runs synchronously on the caller's
/// continuation thread; only the concurrency is capped.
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
