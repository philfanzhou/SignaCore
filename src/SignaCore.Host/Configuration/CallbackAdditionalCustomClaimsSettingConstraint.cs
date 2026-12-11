using System.Text.Json;
using ServiceMantle.Configuration;
using SignaCore.Domain;

namespace SignaCore.Host.Configuration;

/// <summary>
/// Validates the additional callback claim names at every save entry point (the management
/// settings API, first-run setup, and legacy configuration import). A listed name is a promise
/// that an application's claims will reach its tokens, so a mistyped one is silent until someone
/// signs in and the callback answer is skipped; each entry must therefore be a string of the
/// admitted shape, and never a claim type SignaCore writes itself. The entry cap follows the
/// per-type claim cap of the callback response.
/// </summary>
internal sealed class CallbackAdditionalCustomClaimsSettingConstraint : IServiceSettingValueConstraint
{
    internal const string SettingKey = "callback.additional_custom_claims";

    /// <summary>The maximum number of claim names accepted at save time.</summary>
    internal const int MaxEntries = 50;

    public ServiceSettingValueType ValueType => ServiceSettingValueType.Json;

    public string ErrorCode => ServiceSettingDefinitions.CallbackCustomClaimInvalidErrorCode;

    public bool IsSatisfied(ServiceSettingValue value)
    {
        var json = value.GetJson();
        // The root-kind constraint owns the array shape; guard the enumeration here so a different
        // root kind reports the closed constraint failure instead of throwing.
        if (json.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var count = 0;
        foreach (var item in json.EnumerateArray())
        {
            count++;
            if (count > MaxEntries)
            {
                return false;
            }

            var claimType = item.ValueKind == JsonValueKind.String ? item.GetString() : null;
            if (!CallbackClaimPolicy.IsValidClaimTypeName(claimType)
                || CallbackClaimPolicy.ReservedCustomClaimTypes.Contains(claimType!))
            {
                return false;
            }
        }

        return true;
    }
}
