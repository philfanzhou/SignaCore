using SignaCore.Domain.Services;
using Xunit;

namespace SignaCore.Tests.Domain.Services;

public class BcryptWorkGateTests
{
    [Fact]
    public async Task RunAsync_LimitsTheNumberOfConcurrentWorkItems()
    {
        using var gate = new BcryptWorkGate(2);
        using var entered = new SemaphoreSlim(0);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var current = 0;
        var max = 0;

        var tasks = Enumerable.Range(0, 6).Select(_ => Task.Run(async () =>
        {
            await gate.RunAsync(() =>
            {
                var active = Interlocked.Increment(ref current);
                int snapshot;
                while (active > (snapshot = Volatile.Read(ref max)) &&
                       Interlocked.CompareExchange(ref max, active, snapshot) != snapshot)
                {
                }

                entered.Release();
                release.Task.GetAwaiter().GetResult();
                Interlocked.Decrement(ref current);
                return true;
            });
        })).ToArray();

        Assert.True(await entered.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        Assert.True(await entered.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        Assert.False(await entered.WaitAsync(TimeSpan.FromMilliseconds(100), TestContext.Current.CancellationToken));
        release.SetResult();
        await Task.WhenAll(tasks);

        Assert.Equal(2, max);
    }

    [Fact]
    public async Task RunAsync_WhenCancelledWhileWaiting_DoesNotRunTheWork()
    {
        using var gate = new BcryptWorkGate(1);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var holder = Task.Run(async () => await gate.RunAsync(() =>
        {
            entered.SetResult();
            release.Task.GetAwaiter().GetResult();
            return 1;
        }));
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        var ran = false;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => gate.RunAsync(() =>
        {
            ran = true;
            return 2;
        }, cancellation.Token));

        Assert.False(ran);
        release.SetResult();
        Assert.Equal(1, await holder);
    }
}
