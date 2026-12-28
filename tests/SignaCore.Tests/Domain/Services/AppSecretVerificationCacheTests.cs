using SignaCore.Domain.Services;
using SignaCore.Tests.Host.HealthChecks;
using Xunit;

namespace SignaCore.Tests.Domain.Services;

public class AppSecretVerificationCacheTests
{
    [Fact]
    public void StoreAndTryGet_RequiresTheSameAppIdAndSecret()
    {
        var cache = new AppSecretVerificationCache(new ManualTimeProvider(), TimeSpan.FromSeconds(30), 16);

        cache.Store("cached-app", "secret-one", "hash-one");

        Assert.Equal("hash-one", cache.TryGetVerifiedHash("cached-app", "secret-one"));
        Assert.Null(cache.TryGetVerifiedHash("cached-app", "secret-two"));
        Assert.Null(cache.TryGetVerifiedHash("other-app", "secret-one"));
    }

    [Fact]
    public void TryGet_AfterTtlElapsed_ExpiresTheEntry()
    {
        var time = new ManualTimeProvider();
        var cache = new AppSecretVerificationCache(time, TimeSpan.FromSeconds(30), 16);
        cache.Store("cached-app", "secret", "hash");

        time.Advance(TimeSpan.FromSeconds(31));

        Assert.Null(cache.TryGetVerifiedHash("cached-app", "secret"));
    }

    [Fact]
    public void Invalidate_RemovesOnlyTheNamedApplication()
    {
        var cache = new AppSecretVerificationCache(new ManualTimeProvider(), TimeSpan.FromSeconds(30), 16);
        cache.Store("app-a", "secret", "hash-a");
        cache.Store("app-b", "secret", "hash-b");

        cache.Invalidate("app-a");

        Assert.Null(cache.TryGetVerifiedHash("app-a", "secret"));
        Assert.Equal("hash-b", cache.TryGetVerifiedHash("app-b", "secret"));
    }

    [Fact]
    public void Store_AtCapacity_RemainsBounded()
    {
        var cache = new AppSecretVerificationCache(new ManualTimeProvider(), TimeSpan.FromSeconds(30), 2);
        cache.Store("app-a", "secret", "hash-a");
        cache.Store("app-b", "secret", "hash-b");

        cache.Store("app-c", "secret", "hash-c");

        Assert.Null(cache.TryGetVerifiedHash("app-a", "secret"));
        Assert.Null(cache.TryGetVerifiedHash("app-b", "secret"));
        Assert.Equal("hash-c", cache.TryGetVerifiedHash("app-c", "secret"));
    }
}
