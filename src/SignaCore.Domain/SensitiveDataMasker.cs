namespace SignaCore.Domain;

/// <summary>
/// The masking helper for sensitive fields. Every phone number, OpenId and similar field written to
/// the logs, Loki included, has to be masked through it.
/// See the sensitive field masking rules in docs/development/ErrorHandling.md.
/// </summary>
public static class SensitiveDataMasker
{
    /// <summary>
    /// Masks a phone number: the first 3 and the last 4 characters are kept and everything between
    /// them is replaced with ****. For example, 13812341234 becomes 138****1234.
    /// Anything shorter than 7 characters is replaced with **** entirely.
    /// </summary>
    public static string MaskPhone(string? phone) =>
        MaskKeepingEnds(phone, prefixLength: 3, suffixLength: 4);

    /// <summary>
    /// Masks a WeChat OpenId: the first 4 and the last 4 characters are kept and everything between
    /// them is replaced with ****. For example, o1QxYzAbcdefghijklwxyz becomes o1Qx****wxyz.
    /// Anything shorter than 8 characters is replaced with **** entirely.
    /// </summary>
    public static string MaskOpenId(string? openId) =>
        MaskKeepingEnds(openId, prefixLength: 4, suffixLength: 4);

    private static string MaskKeepingEnds(string? value, int prefixLength, int suffixLength)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        if (value.Length < prefixLength + suffixLength) return "****";

        return string.Concat(
            value.AsSpan(0, prefixLength),
            "****",
            value.AsSpan(value.Length - suffixLength));
    }
}
