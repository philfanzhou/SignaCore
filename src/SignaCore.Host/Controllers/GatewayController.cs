using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Domain.Models;
using SignaCore.Domain.Services;
using SignaCore.Host.Http;
using SignaCore.Host.Models;
using SignaCore.Host.Security;
using SignaCore.Host.Services;

namespace SignaCore.Host.Controllers;

/// <summary>
/// Gateway API — called by internal microservices with AppId/AppSecret credentials.
/// Security model:
///   - this API is only for calls from the Docker internal network or a trusted internal network;
///   - the AppSecret travels in an HTTP request header, so production must enable HTTPS (or
///     terminate TLS at the reverse proxy) to keep network sniffing from leaking the credential;
///   - the request logging middleware already redacts the X-Admin-AppSecret header, so that value
///     never appears in the structured logs.
/// </summary>
[Route("api/gateway")]
[ApiController]
[Authorize(Policy = GatewayAppAuthenticationDefaults.Policy)]
public class GatewayController : ControllerBase
{
    // 200 ids of at most 36 characters (a GUID) plus JSON overhead stays far below this bound.
    private const int MaxGatewayBatchBodyBytes = 64 * 1024;

    private readonly ILogger<GatewayController> _logger;

    public GatewayController(ILogger<GatewayController> logger)
    {
        _logger = logger;
    }

    [HttpGet("users/search")]
    public async Task<IActionResult> SearchUsers(
        [FromQuery] string? username,
        [FromQuery] string? phone,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        [FromServices] IUserQueryService userQueryService,
        [FromServices] GatewayValidationService gatewayValidationService,
        CancellationToken cancellationToken = default)
    {
        var authError = await ValidateGatewayRequestAsync(gatewayValidationService, cancellationToken);
        if (authError != null)
        {
            return authError;
        }

        var paging = PageRequest.Normalize(page, pageSize);

        var (users, total) = await userQueryService.SearchUsersAsync(
            username,
            phone,
            paging.Page,
            paging.PageSize,
            cancellationToken);

        return Ok(new PagedResponse<UserListItemResponse>(
            users,
            total,
            paging.Page,
            paging.PageSize));
    }

    [HttpPost("users/batch")]
    [RequestSizeLimit(MaxGatewayBatchBodyBytes)]
    public async Task<IActionResult> GetUsersByIds(
        [FromBody] List<string>? userIds,
        [FromServices] IUserQueryService userQueryService,
        [FromServices] GatewayValidationService gatewayValidationService,
        CancellationToken cancellationToken = default)
    {
        var authError = await ValidateGatewayRequestAsync(gatewayValidationService, cancellationToken);
        if (authError != null)
        {
            return authError;
        }

        if (userIds == null || userIds.Count == 0)
        {
            return Ok(new List<UserListItemResponse>());
        }

        if (userIds.Count > IdentityConstants.MaxGatewayBatchUserIds)
        {
            return BadRequest(new ErrorResponse(
                $"Too many userIds; the maximum is {IdentityConstants.MaxGatewayBatchUserIds} per request."));
        }

        var orderedUsers = await userQueryService.GetUsersByIdsAsync(userIds, cancellationToken);

        return Ok(orderedUsers);
    }

    /// <summary>
    /// GET /api/gateway/auth-capabilities — the login methods the calling application currently
    /// permits, so a site can show or hide SMS login from SignaCore's own application policy.
    /// <para>
    /// The application is always the one the <c>GatewayApp</c> authentication validated for this
    /// request; the action takes no selector, so no query string or body can point it at another
    /// application. It deliberately does not use <see cref="ValidateGatewayRequestAsync"/>, whose
    /// fallback answers with specific reasons that would reveal whether an AppId exists.
    /// </para>
    /// <para>
    /// The registration was loaded from the database by the authentication handler for this very
    /// request, so a committed policy change shows up on the next call without any cache to clear.
    /// The read changes no state, and the answer carries <c>Cache-Control: no-store</c>.
    /// </para>
    /// </summary>
    [HttpGet("auth-capabilities")]
    public async Task<ActionResult<GatewayAuthCapabilitiesResponse>> ReadCapabilitiesAsync(
        [FromServices] BrowserSessionBootstrap bootstrap, CancellationToken cancellationToken)
    {
        var result = GetAuthCapabilities();
        // Legacy clients validate the response body strictly.
        if (Request.Headers["X-Browser-Session"] == "1" &&
            await bootstrap.EnabledAsync(HttpContext.GetValidatedApp()!.Id, cancellationToken))
        {
            Response.Headers["X-Browser-Session"] = "1";
        }
        return result;
    }

    [NonAction]
    public ActionResult<GatewayAuthCapabilitiesResponse> GetAuthCapabilities()
    {
        var app = HttpContext.GetValidatedApp()
            ?? throw new InvalidOperationException("GatewayApp authentication did not provide a validated application.");

        Response.Headers.CacheControl = "no-store";
        return Ok(new GatewayAuthCapabilitiesResponse(
            PasswordEnabled: true,
            SmsLoginEnabled: app.SmsLoginMode is SmsLoginMode.ManualApproval or SmsLoginMode.AutoProvision));
    }

    private async Task<IActionResult?> ValidateGatewayRequestAsync(
        GatewayValidationService gatewayValidationService,
        CancellationToken cancellationToken)
    {
        if (!HttpContext.Request.IsHttps)
        {
            _logger.LogWarning("Gateway request received over non-HTTPS connection from {RemoteIp}; " +
                "AppSecret transmission over plain HTTP is insecure. " +
                "Ensure HTTPS or TLS termination at the reverse proxy in production.",
                HttpContext.Connection.RemoteIpAddress);
        }

        if (HttpContext.GetValidatedApp() is not null)
        {
            return null;
        }

        var appId = HttpContext.GetAppId();
        var appSecret = HttpContext.GetAppSecret();

        if (string.IsNullOrWhiteSpace(appId) || string.IsNullOrWhiteSpace(appSecret))
        {
            return StatusCode(StatusCodes.Status401Unauthorized, new ErrorResponse("Missing gateway credentials."));
        }

        var validation = await gatewayValidationService.ValidateAsync(appId, appSecret, cancellationToken);
        if (!validation.IsSuccess)
        {
            return StatusCode(StatusCodes.Status401Unauthorized, new ErrorResponse(validation.ErrorMessage));
        }

        return null;
    }
}
