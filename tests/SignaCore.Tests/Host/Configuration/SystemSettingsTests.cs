using Microsoft.Extensions.Configuration;
using ServiceMantle.Configuration;
using SignaCore.Domain;
using SignaCore.Host.Configuration;
using Xunit;

namespace SignaCore.Tests.Host.Configuration;

public class ProductSettingDefinitionTableTests
{
    /// <summary>
    /// Only values that first-run setup collects may lack a legacy default. Anything else without
    /// one would make a fresh installation fail validation immediately after setup wrote it.
    /// </summary>
    [Fact]
    public void OnlyTheSetupCollectedValues_LackALegacyDefault()
    {
        var withoutDefault = ServiceSettingDefinitions.Table
            .Where(definition => !definition.HasLegacyDefault)
            .Select(definition => definition.Key)
            .OrderBy(key => key, StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(
            new[] { "endpoints.public_base_url", "jwt.issuer" }
                .OrderBy(key => key, StringComparer.Ordinal),
            withoutDefault);
    }

    [Fact]
    public void JsonLegacyDefaults_AreValidJson()
    {
        foreach (var definition in ServiceSettingDefinitions.Table
                     .Where(item => item.ValueType == ServiceSettingValueType.Json && item.HasLegacyDefault))
        {
            JsonSettingFlattener.Canonicalize(definition.LegacyDefault!);
        }
    }

    /// <summary>
    /// Anything carrying a credential has to be marked sensitive, or it is stored in clear and
    /// returned by settings-list APIs.
    /// </summary>
    [Theory]
    [InlineData("sms.otp_hmac_key")]
    [InlineData("sms.bypass_code")]
    [InlineData("sms.profiles")]
    [InlineData("wechat.app_secret")]
    [InlineData("ldap.directories")]
    [InlineData("consul.token")]
    [InlineData("loki.authorization")]
    public void CredentialBearingSettings_AreMarkedSensitive(string normalizedKey)
    {
        Assert.True(ServiceSettingDefinitions.Find(normalizedKey)?.IsSensitive);
    }

    [Fact]
    public void LegacyDefaults_PreserveTheConsulProductSettings()
    {
        var defaults = ServiceSettingDefinitions.BuildLegacyDefaults();

        Assert.Equal("false", defaults[SystemSettingKeys.ConsulDiscoveryEnabled]);
        Assert.Equal("false", defaults[SystemSettingKeys.ConsulDiscoveryRegister]);
        Assert.Equal("false", defaults[SystemSettingKeys.ConsulDiscoveryDeregister]);
        Assert.Equal("SignaCore", defaults[SystemSettingKeys.ConsulDiscoveryServiceName]);
        Assert.Equal("/health/ready", defaults[SystemSettingKeys.ConsulDiscoveryHealthCheckPath]);
        Assert.Equal("host.docker.internal", defaults[SystemSettingKeys.ConsulHost]);
        Assert.Equal("8500", defaults[SystemSettingKeys.ConsulPort]);
        Assert.Equal(string.Empty, defaults[SystemSettingKeys.ConsulToken]);
    }

    [Fact]
    public void LegacyDefaults_ShipOptionalProvidersDisabled()
    {
        var defaults = ServiceSettingDefinitions.BuildLegacyDefaults();

        Assert.Equal("false", defaults[SystemSettingKeys.LdapEnabled]);
        Assert.Equal("false", defaults[SystemSettingKeys.ConsulDiscoveryEnabled]);
        Assert.Equal("{}", defaults[SystemSettingKeys.SmsProfiles]);
        Assert.Equal(string.Empty, defaults[SystemSettingKeys.WechatAppId]);
        // Callback SSRF gates ship closed (private addresses refused); transport is a deployment
        // decision, so RequireHttps defaults to false (ADR 0008).
        Assert.Equal("false", defaults[SystemSettingKeys.CallbackRequireHttps]);
        Assert.Equal("false", defaults[SystemSettingKeys.CallbackAllowPrivateAddresses]);
    }
}

/// <summary>
/// The frozen input/output contract of the complete-candidate pre-validation entry: fixed inputs
/// with pinned expected keys and closed error codes, captured from the retired legacy validator's
/// behavior baseline. Nothing here computes an expectation from another implementation.
/// </summary>
public class SettingCandidateValidationTests
{
    [Fact]
    public void Validate_WithACompleteSnapshot_ReportsNoErrors()
    {
        Assert.Empty(SharedSettingComposition.ValidateCompleteCandidate(CompleteSnapshot()));
    }

    [Fact]
    public void Validate_ListsEveryMissingKeyAtOnce()
    {
        var values = CompleteSnapshot();
        values.Remove(SystemSettingKeys.JwtAudience);
        values.Remove(SystemSettingKeys.SmsMaxAttempts);

        var errors = SharedSettingComposition.ValidateCompleteCandidate(values);

        // Both keys have catalog defaults; completeness precedes defaults, so a missing key must
        // never be silently filled in by the shared registry.
        Assert.Contains(errors, error =>
            error.Key == "jwt.audience" && error.ErrorCode == SettingCandidateValidation.MissingCode);
        Assert.Contains(errors, error =>
            error.Key == "sms.max_attempts" && error.ErrorCode == SettingCandidateValidation.MissingCode);
    }

    [Fact]
    public void Validate_AcceptsAPlainHttpPublicBaseUrlInEveryEnvironment()
    {
        var values = CompleteSnapshot();
        values[SystemSettingKeys.PublicBaseUrl] = "http://identity.example.test";
        values[SystemSettingKeys.JwtIssuer] = "http://identity.example.test";

        // No https_required code exists for the base URL any more (ADR 0008): only the
        // structural shape and issuer equality are validated.
        Assert.Empty(SharedSettingComposition.ValidateCompleteCandidate(values));
    }

    /// <summary>
    /// Plain HTTP is accepted as-is, in every environment, with no opt-in (ADR 0008).
    /// </summary>
    [Fact]
    public void Validate_AcceptsPlainHttpWithoutAnyOptIn()
    {
        var values = CompleteSnapshot();
        values[SystemSettingKeys.PublicBaseUrl] = "http://identity.example.test";
        values[SystemSettingKeys.JwtIssuer] = "http://identity.example.test";

        Assert.Empty(SharedSettingComposition.ValidateCompleteCandidate(values));
    }

    /// <summary>
    /// A discovery document served from one URL with an `iss` claim naming another is rejected by
    /// every conforming client, so the two are not allowed to drift.
    /// </summary>
    [Fact]
    public void Validate_RejectsAnIssuerThatDoesNotMatchThePublicBaseUrl()
    {
        var values = CompleteSnapshot();
        values[SystemSettingKeys.JwtIssuer] = "https://somewhere.else.test";

        var errors = SharedSettingComposition.ValidateCompleteCandidate(values);

        Assert.Contains(errors, error =>
            error.Key == "jwt.issuer" &&
            error.ErrorCode == SettingCompositeValidator.IssuerMismatchCode);
    }

    [Theory]
    [InlineData(SystemSettingKeys.JwtAudience, "jwt.audience")]
    [InlineData(SystemSettingKeys.AdminUsername, "admin.username")]
    public void Validate_RejectsEmptyRequiredIdentitySettings(string legacyKey, string normalizedKey)
    {
        var values = CompleteSnapshot();
        values[legacyKey] = " ";

        var errors = SharedSettingComposition.ValidateCompleteCandidate(values);

        Assert.Contains(errors, error => error.Key == normalizedKey);
    }

    [Theory]
    [InlineData(SystemSettingKeys.JwtTokenExpirationHours, "0", "setting.number_range")]
    [InlineData(SystemSettingKeys.JwtTokenExpirationHours, "not-a-number", ServiceSettingDefinitions.IntegerErrorCode)]
    [InlineData(SystemSettingKeys.RefreshTokenExpirationDays, "0", "setting.number_range")]
    [InlineData(SystemSettingKeys.PasswordHasherWorkFactor, "4", "setting.number_range")]
    [InlineData(SystemSettingKeys.LdapEnabled, "yes", "setting.invalid_boolean")]
    [InlineData(SystemSettingKeys.LdapDirectories, "{not json", "setting.invalid_json")]
    public void Validate_RejectsOutOfRangeOrMistypedValues(string key, string value, string expectedCode)
    {
        var values = CompleteSnapshot();
        values[key] = value;

        var errors = SharedSettingComposition.ValidateCompleteCandidate(values);

        Assert.Contains(errors, error =>
            error.Key == SharedSettingKeys.NormalizedByLegacyKey[key] &&
            error.ErrorCode == expectedCode);
    }

    /// <summary>
    /// The legacy input form required integer text (<c>NumberStyles.Integer</c>); the shared
    /// registry would accept any decimal that happens to be integral. The candidate entry keeps
    /// the legacy text form ahead of the registry parse.
    /// </summary>
    [Theory]
    [InlineData(SystemSettingKeys.JwtTokenExpirationHours, "2.0")]
    [InlineData(SystemSettingKeys.JwtTokenExpirationHours, "2e0")]
    public void Validate_RejectsNonIntegerNumberTextBeforeTheRegistryParsesIt(string key, string value)
    {
        var values = CompleteSnapshot();
        values[key] = value;

        var errors = SharedSettingComposition.ValidateCompleteCandidate(values);

        Assert.Contains(errors, error =>
            error.Key == SharedSettingKeys.NormalizedByLegacyKey[key] &&
            error.ErrorCode == ServiceSettingDefinitions.IntegerErrorCode);
    }

    [Theory]
    [InlineData("2")]
    [InlineData("+2")]
    [InlineData(" 2 ")]
    public void Validate_AcceptsSignedAndWhitespacePaddedIntegerText(string value)
    {
        var values = CompleteSnapshot();
        values[SystemSettingKeys.JwtTokenExpirationHours] = value;

        Assert.Empty(SharedSettingComposition.ValidateCompleteCandidate(values));
    }

    [Theory]
    [InlineData(SystemSettingKeys.SmsOtpTtlSeconds, "59")]
    [InlineData(SystemSettingKeys.SmsMaxAttempts, "0")]
    [InlineData(SystemSettingKeys.SmsLockoutSeconds, "59")]
    [InlineData(SystemSettingKeys.SmsMinSendIntervalSeconds, "29")]
    [InlineData(SystemSettingKeys.SmsMaxSendsPerHour, "0")]
    public void Validate_RejectsSmsLimitsThatWouldFailApplicationStartup(string key, string value)
    {
        var values = CompleteSnapshot();
        values[key] = value;

        var errors = SharedSettingComposition.ValidateCompleteCandidate(values);

        // The binder message is not surfaced: the closed runtime code carries no values.
        Assert.Contains(errors, error =>
            error.ErrorCode == SettingCompositeValidator.RuntimeInvalidCode);
    }

    [Fact]
    public void Validate_RejectsEnabledLdapWithoutAUsableDirectory()
    {
        var values = CompleteSnapshot();
        values[SystemSettingKeys.LdapEnabled] = "true";

        var errors = SharedSettingComposition.ValidateCompleteCandidate(values);

        Assert.Contains(errors, error =>
            error.ErrorCode == SettingCompositeValidator.RuntimeInvalidCode);
    }

    [Fact]
    public void Validate_RejectsAnInvalidTrustedProxyAddress()
    {
        var values = CompleteSnapshot();
        values[SystemSettingKeys.ReverseProxyKnownProxies] = "[\"not-an-ip\"]";

        var errors = SharedSettingComposition.ValidateCompleteCandidate(values);

        Assert.Contains(errors, error =>
            error.Key == "reverse_proxy.known_proxies" &&
            error.ErrorCode == SettingCompositeValidator.RuntimeInvalidCode);
    }

    /// <summary>
    /// The additional callback claim names pass the complete-candidate entry on the same terms as
    /// the registry: a usable name is accepted, and a claim SignaCore writes itself is refused with
    /// the closed code before any save entry point can store it.
    /// </summary>
    [Theory]
    [InlineData("""["tenant_id"]""", true)]
    [InlineData("""["tenant_id","org.team"]""", true)]
    [InlineData("""["sub"]""", false)]
    [InlineData("""["ROLE"]""", false)]
    public void Validate_AcceptsAUsableCallbackClaimNameAndRefusesAReservedOne(string value, bool accepted)
    {
        var values = CompleteSnapshot();
        values[SystemSettingKeys.CallbackAdditionalCustomClaims] = value;

        var errors = SharedSettingComposition.ValidateCompleteCandidate(values);

        var error = errors.SingleOrDefault(item =>
            item.Key == "callback.additional_custom_claims" &&
            item.ErrorCode == ServiceSettingDefinitions.CallbackCustomClaimInvalidErrorCode);
        Assert.Equal(accepted, error is null);
    }

    [Fact]
    public void Validate_KeepsTheCallbackClaimNameListInsideItsCapAndLengthBound()
    {
        const string key = "callback.additional_custom_claims";
        var cap = CallbackAdditionalCustomClaimsSettingConstraint.MaxEntries;
        string List(int count) =>
            "[" + string.Join(",", Enumerable.Range(0, count).Select(index => $"\"claim_{index}\"")) + "]";

        var values = CompleteSnapshot();
        values[SystemSettingKeys.CallbackAdditionalCustomClaims] = List(cap);
        Assert.DoesNotContain(SharedSettingComposition.ValidateCompleteCandidate(values),
            error => error.Key == key);

        values[SystemSettingKeys.CallbackAdditionalCustomClaims] = List(cap + 1);
        Assert.Contains(SharedSettingComposition.ValidateCompleteCandidate(values),
            error => error.Key == key &&
                error.ErrorCode == ServiceSettingDefinitions.CallbackCustomClaimInvalidErrorCode);

        values[SystemSettingKeys.CallbackAdditionalCustomClaims] =
            $"[\"{new string('a', CallbackClaimPolicy.MaxClaimTypeLength)}\"]";
        Assert.DoesNotContain(SharedSettingComposition.ValidateCompleteCandidate(values),
            error => error.Key == key);

        values[SystemSettingKeys.CallbackAdditionalCustomClaims] =
            $"[\"{new string('a', CallbackClaimPolicy.MaxClaimTypeLength + 1)}\"]";
        Assert.Contains(SharedSettingComposition.ValidateCompleteCandidate(values),
            error => error.Key == key &&
                error.ErrorCode == ServiceSettingDefinitions.CallbackCustomClaimInvalidErrorCode);
    }

    private static Dictionary<string, string> CompleteSnapshot()
    {
        var values = ServiceSettingDefinitions.BuildLegacyDefaults();
        values[SystemSettingKeys.PublicBaseUrl] = "https://identity.example.test";
        values[SystemSettingKeys.JwtIssuer] = "https://identity.example.test";
        values[SystemSettingKeys.AdminUsername] = "admin";
        return values;
    }
}

public class PublicBaseUrlNormalizerTests
{
    [Theory]
    [InlineData("https://identity.example.test/", "https://identity.example.test")]
    [InlineData("  https://identity.example.test  ", "https://identity.example.test")]
    [InlineData("https://identity.example.test:8443", "https://identity.example.test:8443")]
    public void TryNormalize_TrimsAndDropsTheTrailingSlash(string input, string expected)
    {
        Assert.True(PublicBaseUrlNormalizer.TryNormalize(input, out var normalized, out _));
        Assert.Equal(expected, normalized);
    }

    [Theory]
    [InlineData("")]
    [InlineData("identity.example.test")]
    [InlineData("ftp://identity.example.test")]
    [InlineData("https://user:pass@identity.example.test")]
    [InlineData("https://identity.example.test?x=1")]
    [InlineData("https://identity.example.test#fragment")]
    public void TryNormalize_RejectsUnusableValues(string input)
    {
        Assert.False(PublicBaseUrlNormalizer.TryNormalize(input, out _, out _));
    }
}

public class JsonSettingFlattenerTests
{
    /// <summary>
    /// Structured settings have to reach consumers through normal configuration semantics, so an
    /// array stored as JSON must bind exactly like the appsettings.json section it replaced.
    /// </summary>
    [Fact]
    public void Flatten_ExpandsArraysIntoIndexedConfigurationKeys()
    {
        var destination = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

        JsonSettingFlattener.Flatten(
            "Callback:AllowedDomains",
            """["a.example","b.example"]""",
            destination);

        Assert.Equal("a.example", destination["Callback:AllowedDomains:0"]);
        Assert.Equal("b.example", destination["Callback:AllowedDomains:1"]);
    }

    [Fact]
    public void Flatten_ExpandsNestedObjects()
    {
        var destination = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

        JsonSettingFlattener.Flatten(
            "Sms:Profiles",
            """{"production":{"Provider":"AlibabaCloud","SignName":"SignaCore"}}""",
            destination);

        Assert.Equal("AlibabaCloud", destination["Sms:Profiles:production:Provider"]);
        Assert.Equal("SignaCore", destination["Sms:Profiles:production:SignName"]);
    }

    [Fact]
    public void Flatten_KeepsNumbersAndBooleansInTheirJsonForm()
    {
        var destination = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

        JsonSettingFlattener.Flatten("Ldap:Directories", """[{"Port":636,"UseTls":true}]""", destination);

        Assert.Equal("636", destination["Ldap:Directories:0:Port"]);
        Assert.Equal("true", destination["Ldap:Directories:0:UseTls"]);
    }
}

public class JsonExporterTests
{
    [Fact]
    public void Export_ReturnsNullWhenTheSectionIsAbsent()
    {
        Assert.Null(JsonExporter.Export(Section(new Dictionary<string, string?>(), "Missing")));
    }

    [Fact]
    public void Export_RebuildsAnArrayFromIndexedKeys()
    {
        var json = JsonExporter.Export(Section(
            new Dictionary<string, string?>
            {
                ["Callback:AllowedDomains:0"] = "a.example",
                ["Callback:AllowedDomains:1"] = "b.example"
            },
            "Callback:AllowedDomains"));

        Assert.Equal("""["a.example","b.example"]""", json);
    }

    [Fact]
    public void Export_RebuildsNestedObjects()
    {
        var json = JsonExporter.Export(Section(
            new Dictionary<string, string?>
            {
                ["Sms:Profiles:production:Provider"] = "AlibabaCloud"
            },
            "Sms:Profiles"));

        Assert.Equal("""{"production":{"Provider":"AlibabaCloud"}}""", json);
    }

    /// <summary>
    /// Environment variables commonly carry "a,b,c" where appsettings.json expressed an array; the
    /// legacy import has to understand both or it silently drops the deployment's allow lists.
    /// </summary>
    [Fact]
    public void Export_TreatsACommaSeparatedScalarAsAnArray()
    {
        var json = JsonExporter.Export(Section(
            new Dictionary<string, string?> { ["Sms:BypassPhones"] = "13800000000, 13900000000" },
            "Sms:BypassPhones"));

        Assert.Equal("""["13800000000","13900000000"]""", json);
    }

    [Fact]
    public void Export_PassesThroughAScalarThatIsAlreadyJson()
    {
        var json = JsonExporter.Export(Section(
            new Dictionary<string, string?> { ["AdminWeb:AllowedOrigins"] = """[ "https://a.test" ]""" },
            "AdminWeb:AllowedOrigins"));

        Assert.Equal("""["https://a.test"]""", json);
    }

    private static IConfigurationSection Section(Dictionary<string, string?> values, string key) =>
        new ConfigurationBuilder().AddInMemoryCollection(values).Build().GetSection(key);
}
