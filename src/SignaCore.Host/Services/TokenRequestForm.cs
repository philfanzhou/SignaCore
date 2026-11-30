using System.Diagnostics.CodeAnalysis;

namespace SignaCore.Host.Services;

internal static class TokenRequestForm
{
    internal static bool TryReadSingleValue(
        IFormCollection form,
        string name,
        [NotNullWhen(true)] out string? value)
    {
        if (!form.TryGetValue(name, out var values) || values.Count != 1)
        {
            value = null;
            return false;
        }

        value = values[0] ?? string.Empty;
        return true;
    }
}
