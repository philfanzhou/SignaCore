using System.Text.Json;
using System.Text.Json.Serialization;
using ServiceMantle.Configuration;

namespace SignaCore.Host.Configuration;

/// <summary>The switch and complete rule list are one revision. Never merge indexed legacy array entries.</summary>
internal sealed class DelegationPolicy
{
    internal const string Key = "delegation.policy";
    internal const string Disabled = """{"enabled":false,"rules":[]}""";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    [JsonRequired]
    public bool Enabled { get; set; }
    [JsonRequired]
    public Rule[] Rules { get; set; } = [];

    internal sealed class Rule
    {
        public string Source { get; set; } = "";
        public string Target { get; set; } = "";
        public string Tenant { get; set; } = "";
        public string? RoleCallback { get; set; }
        public string Role { get; set; } = "";
        public string[] Scopes { get; set; } = [];
    }

    // Removal is a reset to disabled. Leaving the key missing would allow legacy re-import.
    internal static ServiceSettingUpdateCommand NormalizeReset(ServiceSettingUpdateCommand command)
    {
        if (!command.Changes.Any(pair => pair.Key.Equals(Key, StringComparison.OrdinalIgnoreCase) && pair.Value is null))
            return command;

        var changes = command.Changes.ToDictionary(pair => pair.Key, pair =>
            pair.Key.Equals(Key, StringComparison.OrdinalIgnoreCase) ? pair.Value ?? Disabled : pair.Value);
        return new ServiceSettingUpdateCommand(command.ExpectedVersion, changes, command.Operator);
    }

    internal static bool HasLegacyInput(IConfiguration configuration) =>
        configuration["Delegation:Enabled"] is not null || configuration.GetSection("Delegation:Rules").Exists();

    internal static string LegacyJson(IConfiguration configuration) =>
        JsonSerializer.Serialize(ReadLegacy(configuration), Json);

    private static DelegationPolicy ReadLegacy(IConfiguration configuration) => new()
    {
        Enabled = configuration.GetValue<bool>("Delegation:Enabled"),
        Rules = configuration.GetSection("Delegation:Rules").Get<Rule[]>() ?? []
    };

    internal static DelegationPolicy Read(IConfiguration configuration) =>
        configuration[SystemSettingKeys.DelegationPolicy] is { } policy
            ? JsonSerializer.Deserialize<DelegationPolicy>(policy, Json) ?? throw new InvalidOperationException("Missing delegation policy.")
            : ReadLegacy(configuration);

    internal sealed class Constraint : IServiceSettingValueConstraint
    {
        public ServiceSettingValueType ValueType => ServiceSettingValueType.Json;
        public string ErrorCode => "signacore.setting.delegation_policy";

        public bool IsSatisfied(ServiceSettingValue value)
        {
            try
            {
                var json = value.GetJson();
                if (!UniqueNames(json)) return false;
                var policy = json.Deserialize<DelegationPolicy>(Json);
                if (policy?.Rules is null || (policy.Enabled && policy.Rules.Length == 0)) return false;
                var pairs = new HashSet<(string, string)>();
                foreach (var rule in policy.Rules)
                {
                    if (rule is null || !Valid(rule.Source) || !Valid(rule.Target) || rule.Source == rule.Target
                        || !pairs.Add((rule.Source, rule.Target)) || !Valid(rule.Tenant) || !Valid(rule.Role)
                        || rule.Role.Equals("admin", StringComparison.OrdinalIgnoreCase)
                        || rule.Scopes is not { Length: > 0 }
                        || rule.Scopes.Any(s => !Valid(s) || s.Any(char.IsWhiteSpace) || s.Contains('*'))
                        || (rule.RoleCallback is not null
                            && (!Uri.TryCreate(rule.RoleCallback, UriKind.Absolute, out var uri)
                                || uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length > 0 || uri.Fragment.Length > 0)))
                        return false;
                }

                return true;
            }
            catch (JsonException)
            {
                return false;
            }
        }

        private static bool Valid(string value) =>
            !string.IsNullOrWhiteSpace(value) && value.Trim() == value && !value.Any(char.IsControl);

        private static bool UniqueNames(JsonElement json)
        {
            if (json.ValueKind == JsonValueKind.Array) return json.EnumerateArray().All(UniqueNames);
            if (json.ValueKind != JsonValueKind.Object) return true;
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            return json.EnumerateObject().All(p => names.Add(p.Name) && UniqueNames(p.Value));
        }
    }
}
