using Microsoft.EntityFrameworkCore;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Domain.Validators;
using SignaCore.Host.Http;
using SignaCore.Host.Security;

namespace SignaCore.Host.Middleware;

/// <summary>
/// A preflight admits only a registered Public Origin and the endpoint's exact request shape.
/// Actual responses require a validated application binding; the preflight never supplies one.
/// <para>
/// The Discovery metadata is the one route without an application to bind: it is public and
/// identical for every caller, so any Origin registered to an active Public application reads it.
/// A browser client reads it before it holds anything, so without this it could never learn the
/// endpoints it is registered to call.
/// </para>
/// </summary>
public sealed class PublicOidcCorsMiddleware(RequestDelegate next)
{
    private const string UserInfoAppIdItem = "SignaCore.UserInfoValidatedAppId";
    public static void BindUserInfo(HttpContext context, string appId) =>
        context.Items[UserInfoAppIdItem] = appId;

    public async Task InvokeAsync(HttpContext context, IdentityDbContext database, IWebHostEnvironment environment)
    {
        var token = context.Request.Path == "/oauth2/token";
        var userInfo = context.Request.Path == "/oauth2/userinfo";
        var discovery = WellKnownEndpoints.IsDiscovery(context.Request.Path.Value ?? string.Empty);
        if (!token && !userInfo && !discovery)
        {
            await next(context);
            return;
        }

        var origin = ReadOrigin(context, environment.IsDevelopment());
        if (HttpMethods.IsOptions(context.Request.Method))
        {
            AddVary(context.Response, "Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers");
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers.Pragma = "no-cache";
            context.Response.StatusCode = StatusCodes.Status204NoContent;
            if (origin is null || !ValidPreflight(context.Request, token, discovery))
            {
                return;
            }

            var registered = await IsRegisteredPublicOriginAsync(database, origin, context.RequestAborted);
            if (registered && !context.RequestAborted.IsCancellationRequested)
            {
                context.Response.Headers.AccessControlAllowOrigin = origin;
                context.Response.Headers.AccessControlAllowMethods = token ? "POST" : "GET";
                context.Response.Headers.AccessControlAllowHeaders = token
                    ? "Content-Type"
                    : discovery ? "Accept" : "Authorization";
            }

            return;
        }

        AddVary(context.Response, "Origin");
        if (origin is not null)
        {
            context.Response.OnStarting(async () =>
            {
                if (context.RequestAborted.IsCancellationRequested
                    || !(token ? HttpMethods.IsPost(context.Request.Method) : HttpMethods.IsGet(context.Request.Method)))
                {
                    return;
                }

                if (discovery)
                {
                    var registered = await IsRegisteredPublicOriginAsync(database, origin, context.RequestAborted);
                    if (registered && !context.RequestAborted.IsCancellationRequested)
                    {
                        context.Response.Headers.AccessControlAllowOrigin = origin;
                    }

                    return;
                }

                string? appId;
                if (token)
                {
                    appId = BoundedOidcFormReadingMiddleware.GetStatus(context) == OidcBoundedFormStatus.Parsed
                        && context.Request.HasFormContentType
                        && context.Request.Form["grant_type"].Count == 1
                        && IsBrowserReadableGrant(context.Request.Form["grant_type"][0])
                        ? context.GetValidatedApp()?.AppId : null;
                }
                else
                {
                    appId = context.Items.TryGetValue(UserInfoAppIdItem, out var value) ? value as string : null;
                }

                if (appId is null)
                {
                    return;
                }

                var allowed = await IsRegisteredOriginOfAppAsync(database, origin, appId, context.RequestAborted);
                if (allowed && !context.RequestAborted.IsCancellationRequested)
                {
                    context.Response.Headers.AccessControlAllowOrigin = origin;
                }
            });
        }

        await next(context);
    }

    // The Discovery metadata and every preflight bind to no application, so one exact Origin
    // registered to any active Public application is enough. The preflight cannot bind an
    // application because it carries no token form.
    private static Task<bool> IsRegisteredPublicOriginAsync(
        IdentityDbContext database,
        string origin,
        CancellationToken cancellationToken) =>
        database.AppAllowedOrigins.AsNoTracking().AnyAsync(
            row => row.CanonicalOrigin == origin
                && row.AppRegistration.IsActive
                && row.AppRegistration.ClientType == OidcClientType.Public,
            cancellationToken);

    private static Task<bool> IsRegisteredOriginOfAppAsync(
        IdentityDbContext database,
        string origin,
        string appId,
        CancellationToken cancellationToken) =>
        database.AppAllowedOrigins.AsNoTracking().AnyAsync(
            row => row.CanonicalOrigin == origin
                && row.AppRegistration.AppId == appId
                && row.AppRegistration.IsActive
                && row.AppRegistration.ClientType == OidcClientType.Public,
            cancellationToken);

    private static string? ReadOrigin(HttpContext context, bool development)
    {
        var values = context.Request.Headers.Origin;
        if (values.Count != 1)
        {
            return null;
        }

        var origin = values[0];
        try
        {
            var canonical = OidcAllowedOriginValidator.ValidateAndCanonicalize([origin!], development)[0];
            return string.Equals(origin, canonical, StringComparison.Ordinal) ? origin : null;
        }
        catch (OidcClientConfigurationException)
        {
            return null;
        }
    }

    // Code redemption and refresh rotation share one read condition: the validated Public app must register the Origin.
    private static bool IsBrowserReadableGrant(string? grantType) =>
        string.Equals(grantType, "authorization_code", StringComparison.Ordinal)
        || string.Equals(grantType, "refresh_token", StringComparison.Ordinal);

    private static bool ValidPreflight(HttpRequest request, bool token, bool discovery)
    {
        var method = request.Headers.AccessControlRequestMethod;
        if (method.Count != 1
            || !string.Equals(method[0], token ? "POST" : "GET", StringComparison.Ordinal))
        {
            return false;
        }

        var headers = request.Headers.AccessControlRequestHeaders;
        // A Discovery read needs no header a browser has to clear, so an absent list is the normal
        // shape; Accept is the only one admitted when a client library lists it anyway.
        if (discovery)
        {
            return headers.Count == 0
                || (headers.Count == 1
                    && string.Equals(headers[0], "accept", StringComparison.OrdinalIgnoreCase));
        }

        return headers.Count == 1
            && string.Equals(headers[0], token ? "content-type" : "authorization", StringComparison.OrdinalIgnoreCase);
    }

    private static void AddVary(HttpResponse response, params string[] names)
    {
        var existing = response.Headers.Vary.ToString();
        var members = existing.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToList();
        foreach (var name in names)
        {
            if (!members.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                members.Add(name);
            }
        }

        response.Headers.Vary = string.Join(", ", members);
    }
}
