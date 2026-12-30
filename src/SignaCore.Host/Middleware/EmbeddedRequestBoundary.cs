using SignaCore.Host.Http;

namespace SignaCore.Host.Middleware;

public sealed class EmbeddedRequestBoundary(RequestDelegate next)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var request = context.Request;
        if (!request.Path.StartsWithSegments("/internal/embedded"))
        {
            await next(context);
            return;
        }

        context.Response.OnStarting(() =>
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.Pragma = "no-cache";
            return Task.CompletedTask;
        });
        if (!HttpMethods.IsPost(request.Method) || request.QueryString.HasValue
            || request.Headers.ContainsKey("Cookie") || request.Headers.ContainsKey("Origin")
            || request.Headers.ContainsKey(IdentityHeaders.AppSecret) || request.Headers.ContainsKey(IdentityHeaders.AppId)
            || request.Headers.Authorization.Count != 1
            || !request.Headers.Authorization.ToString().StartsWith("Basic ", StringComparison.OrdinalIgnoreCase)
            || !request.HasJsonContentType())
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        // Bound chunked requests before the authentication handler can inspect any form fields.
        var bytes = new byte[16385];
        var original = request.Body;
        try
        {
            int size = await original.ReadAtLeastAsync(bytes, bytes.Length, false, context.RequestAborted);
            if (size == bytes.Length)
            {
                context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
                return;
            }
            request.Body = new MemoryStream(bytes, 0, size, writable: false);
            await next(context);
        }
        finally
        {
            request.Body = original;
            Array.Clear(bytes);
        }
    }
}
