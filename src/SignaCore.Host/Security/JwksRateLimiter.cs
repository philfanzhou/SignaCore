using System.Threading.RateLimiting;

namespace SignaCore.Host.Security;

/// <summary>
/// The per-client JWKS request budget: 60 requests per 60-second fixed window, partitioned by the
/// client IP so one noisy caller (or a shared NAT) cannot exhaust key distribution for every other
/// consumer of this process. Rejections carry no queue and fail fast.
/// </summary>
public sealed class JwksRateLimiter : IDisposable
{
    public const int PermitLimit = 60;
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(60);

    private readonly PartitionedRateLimiter<HttpContext> _limiter;

    public JwksRateLimiter()
    {
        _limiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
            RateLimitPartition.GetFixedWindowLimiter(
                PartitionKey(context),
                _ => new FixedWindowRateLimiterOptions
                {
                    PermitLimit = PermitLimit,
                    Window = Window,
                    QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                    QueueLimit = 0,
                    AutoReplenishment = true
                }));
    }

    public static string PartitionKey(HttpContext context) =>
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    public ValueTask<RateLimitLease> AcquireAsync(HttpContext context) =>
        _limiter.AcquireAsync(context, permitCount: 1, context.RequestAborted);

    public void Dispose() => _limiter.Dispose();
}
