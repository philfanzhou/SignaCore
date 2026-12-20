using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SignaCore.Database;
using SignaCore.Host.Security;
using SignaCore.Host.Services;

namespace SignaCore.Host.Controllers;

[AllowAnonymous]
[ApiController]
[Route("oauth2/session/bootstrap")]
public sealed class BrowserSessionController(BrowserSessionBootstrap bootstrap, JwtOptions options,
    IIdentitySessionCookieReader cookies) : ControllerBase
{
    private const string Proof = "__Host-sso-proof";
    private const string Ticket = "__Host-sso-ticket";
    private const string Context = "__Host-browser-context";

    private bool SameOrigin()
    {
        Response.Headers.CacheControl = "no-store";
        return Request.Headers["X-Browser-Session"] == "1" &&
            Uri.TryCreate(options.Issuer, UriKind.Absolute, out var issuer) &&
            issuer.Scheme == Uri.UriSchemeHttps &&
            Request.Headers.Origin.ToString() == issuer.GetLeftPart(UriPartial.Authority);
    }

    private void Finish(string state)
    {
        var cookie = new CookieOptions { Secure = true, HttpOnly = true, SameSite = SameSiteMode.Lax, Path = "/" };
        Response.Cookies.Delete(Proof, cookie);
        Response.Cookies.Delete(Ticket, cookie);
        // An opaque generation is only an invalidation signal. It never authenticates a caller.
        Response.Cookies.Append(Context, state + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)), cookie);
    }

    [HttpPost]
    public async Task<IActionResult> Start(CancellationToken ct)
    {
        if (!SameOrigin()) return StatusCode(403);
        if (Request.Cookies[Proof] is not { Length: 64 } proof ||
            Request.Cookies[Ticket] is not { Length: 64 } ticket) return BadRequest();
        var previous = await cookies.TryReadSessionIdAsync(HttpContext);
        var id = await bootstrap.ConsumeAsync(ticket, proof, previous, ct);
        if (id == null) return Unauthorized();

        await HttpContext.SignInAsync(IdentitySessionDefaults.AuthenticationScheme,
            IdentitySessionPrincipal.Create(id.Value), new AuthenticationProperties { IsPersistent = false });
        Finish("active-");
        return NoContent();
    }

    [HttpPost("logout")]
    public async Task<IActionResult> Logout(CancellationToken ct)
    {
        if (!SameOrigin()) return StatusCode(403);
        var id = await cookies.TryReadSessionIdAsync(HttpContext);
        if (id.HasValue && await bootstrap.RevokeAsync(id.Value, ct))
            await HttpContext.SignOutAsync(IdentitySessionDefaults.AuthenticationScheme);
        Finish("ended-");
        return NoContent();
    }
}
