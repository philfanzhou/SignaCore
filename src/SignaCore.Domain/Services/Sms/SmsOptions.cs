namespace SignaCore.Domain.Services.Sms;

public class SmsOptions
{
    public const string SectionName = "Sms";

    /// <summary>
    /// The shortest HMAC key the one-time-code MAC accepts, in bytes. The settings validation and
    /// the send path share this bound, so neither states the length on its own.
    /// </summary>
    internal const int MinimumHmacKeyBytes = 32;

    /// <summary>The shortest accepted one-time-code lifetime, in seconds.</summary>
    private const int MinimumOtpTtlSeconds = 60;

    /// <summary>The longest accepted one-time-code lifetime, in seconds.</summary>
    private const int MaximumOtpTtlSeconds = 900;

    /// <summary>The smallest accepted number of verification attempts.</summary>
    private const int MinimumAttempts = 1;

    /// <summary>The largest accepted number of verification attempts.</summary>
    private const int MaximumAttempts = 10;

    /// <summary>The shortest accepted lockout, in seconds.</summary>
    private const int MinimumLockoutSeconds = 60;

    /// <summary>The longest accepted lockout, in seconds.</summary>
    private const int MaximumLockoutSeconds = 86400;

    /// <summary>The shortest accepted minimum send interval, in seconds.</summary>
    private const int MinimumSendIntervalSeconds = 30;

    /// <summary>The longest accepted minimum send interval, in seconds.</summary>
    private const int MaximumSendIntervalSeconds = 3600;

    /// <summary>The smallest accepted number of sends per hour.</summary>
    private const int MinimumSendsPerHour = 1;

    /// <summary>The largest accepted number of sends per hour.</summary>
    private const int MaximumSendsPerHour = 100;

    /// <summary>The longest accepted SMS profile key, in characters.</summary>
    private const int MaximumProfileKeyLength = 64;

    /// <summary>The default one-time-code lifetime, in seconds.</summary>
    private const int DefaultOtpTtlSeconds = 300;

    /// <summary>The default number of verification attempts.</summary>
    private const int DefaultAttempts = 5;

    /// <summary>The default lockout, in seconds.</summary>
    private const int DefaultLockoutSeconds = 600;

    /// <summary>The default minimum send interval, in seconds.</summary>
    private const int DefaultSendIntervalSeconds = 60;

    /// <summary>The default number of sends per hour.</summary>
    private const int DefaultSendsPerHour = 5;

    /// <summary>The default number of sends per day.</summary>
    private const int DefaultSendsPerDay = 10;

    public int OtpTtlSeconds { get; set; } = DefaultOtpTtlSeconds;
    public int MaxAttempts { get; set; } = DefaultAttempts;
    public int LockoutSeconds { get; set; } = DefaultLockoutSeconds;
    public int MinSendIntervalSeconds { get; set; } = DefaultSendIntervalSeconds;
    public int MaxSendsPerHour { get; set; } = DefaultSendsPerHour;
    public int MaxSendsPerDay { get; set; } = DefaultSendsPerDay;
    public string? OtpHmacKey { get; set; }
    public Dictionary<string, SmsProviderProfile> Profiles { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// SMS bypass code for development/staging. Empty or null = bypass disabled (production-safe default).
    /// Set via Sms:BypassCode in configuration.
    /// </summary>
    public string? BypassCode { get; set; }

    /// <summary>
    /// The allow-list of phone numbers that may use <see cref="BypassCode"/>.
    /// An empty list means the bypass is disabled entirely, even when <see cref="BypassCode"/> is
    /// configured.
    /// Set via Sms:BypassPhones (a JSON array or a comma-separated string).
    /// Case-insensitive rules do not apply to phone numbers: they are compared as written, using
    /// Ordinal comparison, with leading and trailing whitespace removed.
    /// </summary>
    public IReadOnlyList<string> BypassPhones { get; set; } = Array.Empty<string>();

    public void Validate(bool isDevelopment)
    {
        if (OtpTtlSeconds is < MinimumOtpTtlSeconds or > MaximumOtpTtlSeconds ||
            MaxAttempts is < MinimumAttempts or > MaximumAttempts ||
            LockoutSeconds is < MinimumLockoutSeconds or > MaximumLockoutSeconds ||
            MinSendIntervalSeconds is < MinimumSendIntervalSeconds or > MaximumSendIntervalSeconds ||
            MaxSendsPerHour is < MinimumSendsPerHour or > MaximumSendsPerHour ||
            MaxSendsPerDay < MaxSendsPerHour)
        {
            throw new InvalidOperationException("SMS verification-code limits are invalid.");
        }

        var hmacKeyLength = DecodeHmacKey().Length;
        if ((!string.IsNullOrWhiteSpace(OtpHmacKey) || Profiles.Count > 0) && hmacKeyLength < MinimumHmacKeyBytes)
        {
            throw new InvalidOperationException("Sms:OtpHmacKey must be a base64-encoded key of at least 32 bytes.");
        }

        foreach (var (key, profile) in Profiles)
        {
            if (string.IsNullOrWhiteSpace(key) || key.Length > MaximumProfileKeyLength)
                throw new InvalidOperationException("SMS profile keys must contain 1 to 64 characters.");
            profile.Validate(key, isDevelopment);
        }
    }

    public byte[] DecodeHmacKey()
    {
        if (string.IsNullOrWhiteSpace(OtpHmacKey)) return [];
        try { return Convert.FromBase64String(OtpHmacKey); }
        catch (FormatException) { throw new InvalidOperationException("Sms:OtpHmacKey must be base64 encoded."); }
    }
}

public sealed class SmsProviderProfile
{
    public string Provider { get; set; } = string.Empty;
    public string AccessKeyId { get; set; } = string.Empty;
    public string AccessKeySecret { get; set; } = string.Empty;
    public string SignName { get; set; } = string.Empty;
    public string TemplateId { get; set; } = string.Empty;
    public string? SmsSdkAppId { get; set; }
    public string? Region { get; set; }

    internal void Validate(string key, bool isDevelopment)
    {
        if (string.Equals(Provider, SmsProviderNames.Logging, StringComparison.OrdinalIgnoreCase))
        {
            if (!isDevelopment) throw new InvalidOperationException($"SMS profile '{key}' uses the development-only logging provider.");
            return;
        }

        if (string.IsNullOrWhiteSpace(AccessKeyId) || string.IsNullOrWhiteSpace(AccessKeySecret) ||
            string.IsNullOrWhiteSpace(SignName) || string.IsNullOrWhiteSpace(TemplateId))
        {
            throw new InvalidOperationException($"SMS profile '{key}' is incomplete.");
        }

        if (string.Equals(Provider, SmsProviderNames.TencentCloud, StringComparison.OrdinalIgnoreCase) &&
            (string.IsNullOrWhiteSpace(SmsSdkAppId) || string.IsNullOrWhiteSpace(Region)))
        {
            throw new InvalidOperationException($"Tencent Cloud SMS profile '{key}' requires SmsSdkAppId and Region.");
        }

        if (!string.Equals(Provider, SmsProviderNames.AlibabaCloud, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(Provider, SmsProviderNames.TencentCloud, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"SMS profile '{key}' has an unsupported provider.");
        }
    }
}

public static class SmsProviderNames
{
    public const string AlibabaCloud = "AlibabaCloud";
    public const string TencentCloud = "TencentCloud";
    public const string Logging = "Logging";
}
