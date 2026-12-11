using SignaCore.Database;
using SignaCore.Domain;
using SignaCore.Domain.Services;
using Xunit;

namespace SignaCore.Tests.Domain;

/// <summary>
/// The two rules a custom callback claim name has to pass, and which names are on which side of
/// them: the names every deployment admits, the names no deployment can admit, and the names one
/// deployment lists in addition.
/// </summary>
public class CallbackClaimPolicyTests
{
    [Fact]
    public void BuiltInNames_AreTheSevenNamesEveryDeploymentAdmits()
    {
        string[] expected =
        [
            "class_name", "department", "grade", "organization", "school", "subject", "title"
        ];

        Assert.Equal(expected, CallbackClaimPolicy.BuiltInCustomClaimTypes.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void ReservedNames_CarryEveryTokenBindingClaimAndTheTwoDedicatedCallbackTypes()
    {
        Assert.All(InteractiveAccessTokenFactory.ReservedClaimTypes,
            claimType => Assert.Contains(claimType, CallbackClaimPolicy.ReservedCustomClaimTypes));
        Assert.Contains(IdentityConstants.ClaimRole, CallbackClaimPolicy.ReservedCustomClaimTypes);
        Assert.Contains(IdentityConstants.ClaimPermission, CallbackClaimPolicy.ReservedCustomClaimTypes);

        // A name every deployment admits can never be one SignaCore writes itself.
        Assert.All(CallbackClaimPolicy.BuiltInCustomClaimTypes,
            claimType => Assert.DoesNotContain(claimType, CallbackClaimPolicy.ReservedCustomClaimTypes));
    }

    [Fact]
    public void DefaultPolicy_AdmitsTheBuiltInNamesAndNothingElse()
    {
        Assert.All(CallbackClaimPolicy.BuiltInCustomClaimTypes,
            claimType => Assert.True(CallbackClaimPolicy.Default.IsAdmittedCustomClaimType(claimType)));

        Assert.False(CallbackClaimPolicy.Default.IsAdmittedCustomClaimType("tenant_id"));
        Assert.False(CallbackClaimPolicy.Default.IsAdmittedCustomClaimType("sub"));
        Assert.False(CallbackClaimPolicy.Default.IsAdmittedCustomClaimType(null));
        Assert.False(CallbackClaimPolicy.Default.IsAdmittedCustomClaimType(string.Empty));
    }

    [Fact]
    public void AdditionalNames_AreAdmittedAlongsideTheBuiltInOnes()
    {
        var policy = new CallbackClaimPolicy(["tenant_id", "org.team"]);

        Assert.True(policy.IsAdmittedCustomClaimType("tenant_id"));
        Assert.True(policy.IsAdmittedCustomClaimType("org.team"));
        Assert.True(policy.IsAdmittedCustomClaimType("department"));
        Assert.False(policy.IsAdmittedCustomClaimType("tid"));
    }

    [Fact]
    public void AdditionalNames_AreMatchedWithoutRegardToCase()
    {
        var policy = new CallbackClaimPolicy(["Tenant_Id"]);

        Assert.True(policy.IsAdmittedCustomClaimType("TENANT_ID"));
        Assert.True(policy.IsAdmittedCustomClaimType("Department"));
    }

    /// <summary>
    /// The setting constraint refuses these at save time. A value that reaches the process another
    /// way is dropped here, so it still cannot widen the policy.
    /// </summary>
    [Fact]
    public void AdditionalNames_CannotWidenThePolicyPastTheReservedNamesOrTheAdmittedShape()
    {
        var policy = new CallbackClaimPolicy(
        [
            "sub", "role", "tenant id", string.Empty,
            new string('a', CallbackClaimPolicy.MaxClaimTypeLength + 1)
        ]);

        Assert.False(policy.IsAdmittedCustomClaimType("sub"));
        Assert.False(policy.IsAdmittedCustomClaimType("role"));
        Assert.False(policy.IsAdmittedCustomClaimType("tenant id"));
        Assert.False(policy.IsAdmittedCustomClaimType(string.Empty));
        Assert.False(policy.IsAdmittedCustomClaimType(new string('a', CallbackClaimPolicy.MaxClaimTypeLength + 1)));

        // The built-in names survive an unusable entry next to them.
        Assert.True(policy.IsAdmittedCustomClaimType("school"));
    }

    [Theory]
    [InlineData("tenant_id", true)]
    [InlineData("tid", true)]
    [InlineData("org.team", true)]
    [InlineData("https://claims.example.com/tenant", true)]
    [InlineData("Team-42", true)]
    [InlineData(null, false)]
    [InlineData("", false)]
    [InlineData("tenant id", false)]
    [InlineData("tenant\tid", false)]
    [InlineData("租户", false)]
    public void IsValidClaimTypeName_AdmitsPrintableAsciiWithoutSpaces(string? claimType, bool expected)
    {
        Assert.Equal(expected, CallbackClaimPolicy.IsValidClaimTypeName(claimType));
    }

    [Fact]
    public void IsValidClaimTypeName_EnforcesTheLengthBound()
    {
        Assert.True(CallbackClaimPolicy.IsValidClaimTypeName(
            new string('a', CallbackClaimPolicy.MaxClaimTypeLength)));
        Assert.False(CallbackClaimPolicy.IsValidClaimTypeName(
            new string('a', CallbackClaimPolicy.MaxClaimTypeLength + 1)));
    }
}
