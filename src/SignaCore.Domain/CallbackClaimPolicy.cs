using SignaCore.Database;
using SignaCore.Domain.Services;

namespace SignaCore.Domain;

/// <summary>
/// Which custom claim type names an application's callback may use in the <c>customClaims</c>
/// member of its answer. Every deployment admits the built-in names and may list more.
/// <para>
/// The names SignaCore writes into a token itself are refused first, whichever names a
/// deployment lists: a callback can never replace, remove, or duplicate a token's binding claims
/// on any issuance path. The interactive constructor keeps its own copy of that rule as defense
/// in depth; the direct credential grants have only this one.
/// </para>
/// </summary>
public sealed class CallbackClaimPolicy
{
    /// <summary>The longest custom claim type name a deployment may list.</summary>
    public const int MaxClaimTypeLength = 128;

    /// <summary>The custom claim type names every deployment admits.</summary>
    public static IReadOnlySet<string> BuiltInCustomClaimTypes { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        "department", "class_name", "grade", "subject", "school", "organization", "title"
    };

    /// <summary>
    /// The claim types no callback may supply as a custom claim: the binding claims only the
    /// token constructors write, and the two types the callback sets through its dedicated
    /// <c>roles</c> and <c>permissions</c> members.
    /// </summary>
    public static IReadOnlySet<string> ReservedCustomClaimTypes { get; } =
        new HashSet<string>(
            InteractiveAccessTokenFactory.ReservedClaimTypes.Concat(
            [
                IdentityConstants.ClaimRole,
                IdentityConstants.ClaimPermission,
                "act", "may_act"
            ]),
            StringComparer.OrdinalIgnoreCase);

    /// <summary>The policy of a deployment that lists no additional names.</summary>
    public static CallbackClaimPolicy Default { get; } = new([]);

    private readonly HashSet<string> _admitted =
        new(BuiltInCustomClaimTypes, StringComparer.OrdinalIgnoreCase);

    public CallbackClaimPolicy(IEnumerable<string> additionalCustomClaimTypes)
    {
        ArgumentNullException.ThrowIfNull(additionalCustomClaimTypes);
        foreach (var claimType in additionalCustomClaimTypes)
        {
            // The setting constraint refuses anything else at save time. A value that reaches the
            // process another way still cannot widen the policy past the reserved names.
            if (IsValidClaimTypeName(claimType) && !ReservedCustomClaimTypes.Contains(claimType))
            {
                _admitted.Add(claimType);
            }
        }
    }

    /// <summary>True when a callback may return <paramref name="claimType"/> as a custom claim.</summary>
    public bool IsAdmittedCustomClaimType(string? claimType) =>
        IsValidClaimTypeName(claimType)
        && !ReservedCustomClaimTypes.Contains(claimType!)
        && _admitted.Contains(claimType!);

    /// <summary>
    /// The shape of a claim type name a deployment may list: 1–128 printable ASCII characters
    /// without spaces, so it can carry a short name such as <c>tenant_id</c> or a namespaced URL.
    /// </summary>
    public static bool IsValidClaimTypeName(string? claimType) =>
        claimType is { Length: >= 1 and <= MaxClaimTypeLength }
        && claimType.All(character => character is >= '!' and <= '~');
}
