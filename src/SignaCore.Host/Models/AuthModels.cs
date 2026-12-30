namespace SignaCore.Host.Models;

/// <summary>
/// HTTP request body for POST /api/auth/callback/register.
/// </summary>
public sealed class RegisterCallbackRequest
{
    public string CallbackUrl { get; set; } = string.Empty;
    public int TtlSeconds { get; set; }
}

/// <summary>
/// HTTP response body for POST /api/auth/callback/register.
/// </summary>
public sealed class RegisterCallbackResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public long ExpiresAt { get; set; }
}
