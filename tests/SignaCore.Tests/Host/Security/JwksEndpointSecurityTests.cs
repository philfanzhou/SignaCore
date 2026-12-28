using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.Tokens;
using SignaCore.Host;
using SignaCore.Host.Security;
using Xunit;

namespace SignaCore.Tests.Host.Security;

public class JwksDocumentCacheTests
{
    private static RsaSecurityKey CreateKey(string keyId)
    {
        var rsa = RSA.Create(2048);
        return new RsaSecurityKey(rsa) { KeyId = keyId };
    }

    [Fact]
    public void Get_WithTheSameKeySet_ReusesTheSerializedDocumentAndETag()
    {
        var cache = new JwksDocumentCache();
        var keys = new[] { CreateKey("key-a") };

        var first = cache.Get(keys);
        var second = cache.Get(keys);

        Assert.Same(first, second);
        Assert.Contains("\"kid\":\"key-a\"", first.Json, StringComparison.Ordinal);
        Assert.StartsWith("\"", first.ETag, StringComparison.Ordinal);
        Assert.EndsWith("\"", first.ETag, StringComparison.Ordinal);
    }

    [Fact]
    public void Get_WhenTheKeySetChanges_RebuildsTheDocumentAndETag()
    {
        var cache = new JwksDocumentCache();
        var first = cache.Get(new[] { CreateKey("key-a") });

        var second = cache.Get(new[] { CreateKey("key-b") });

        Assert.NotSame(first, second);
        Assert.NotEqual(first.ETag, second.ETag);
        Assert.Contains("\"kid\":\"key-b\"", second.Json, StringComparison.Ordinal);
        Assert.DoesNotContain("key-a", second.Json, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("\"other\"", false)]
    [InlineData("*", true)]
    [InlineData("\"other\", \"match\"", true)]
    [InlineData("W/\"match\"", true)]
    public void MatchesIfNoneMatch_HandlesWildcardWeakAndListForms(string? header, bool expected)
    {
        var matches = JwksDocumentCache.MatchesIfNoneMatch(header, "\"match\"");

        Assert.Equal(expected, matches);
    }

    [Fact]
    public void MatchesIfNoneMatch_ExactQuotedETagMatches()
    {
        Assert.True(JwksDocumentCache.MatchesIfNoneMatch("\"etag-value\"", "\"etag-value\""));
        Assert.False(JwksDocumentCache.MatchesIfNoneMatch("\"etag-value\"", "\"different\""));
    }
}

public class JwksRateLimiterTests
{
    private static DefaultHttpContext CreateContext(string? remoteIp)
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = remoteIp is null ? null : IPAddress.Parse(remoteIp);
        return context;
    }

    [Fact]
    public async Task AcquireAsync_BudgetsEachClientIpIndependently()
    {
        using var limiter = new JwksRateLimiter();
        var clientA = CreateContext("203.0.113.10");
        for (var i = 0; i < JwksRateLimiter.PermitLimit; i++)
        {
            using var lease = await limiter.AcquireAsync(clientA);
            Assert.True(lease.IsAcquired);
        }

        using var rejected = await limiter.AcquireAsync(clientA);
        Assert.False(rejected.IsAcquired);

        var clientB = CreateContext("203.0.113.11");
        using var otherClientLease = await limiter.AcquireAsync(clientB);
        Assert.True(otherClientLease.IsAcquired);
    }

    [Fact]
    public void PartitionKey_UsesRemoteIpOrTheUnknownBucket()
    {
        Assert.Equal("203.0.113.10", JwksRateLimiter.PartitionKey(CreateContext("203.0.113.10")));
        Assert.Equal("unknown", JwksRateLimiter.PartitionKey(CreateContext(null)));
    }
}
