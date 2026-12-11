using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using ServiceMantle;
using ServiceMantle.Configuration;
using SignaCore.Database;
using SignaCore.Domain;
using SignaCore.Domain.Keys;
using SignaCore.Host;
using SignaCore.Host.Configuration;
using SignaCore.Host.Startup;
using SignaCore.Tests.Domain;
using Xunit;

namespace SignaCore.Tests.Host.Configuration;

/// <summary>
/// How the callback claim policy is composed. The setting reaches it as the indexed array keys the
/// settings snapshot expands a stored JSON array into, and the composition hands it to the
/// <see cref="CallbackService"/> that reads a callback answer. A deployment that lists no
/// additional name gets the built-in names only — including a deployment whose aggregate was
/// written before the key existed.
/// </summary>
public class CallbackClaimPolicyRegistrationTests
{
    private const string NormalizedKey = "callback.additional_custom_claims";

    [Fact]
    public void AddIdentityInfrastructure_WithoutTheSetting_AdmitsTheBuiltInNamesOnly()
    {
        var policy = ResolvePolicy(BuildConfiguration([]));

        Assert.True(policy.IsAdmittedCustomClaimType("department"));
        Assert.False(policy.IsAdmittedCustomClaimType("tenant_id"));
    }

    [Fact]
    public void AddIdentityInfrastructure_WithTheSetting_AdmitsTheListedNames()
    {
        var policy = ResolvePolicy(BuildConfiguration(new Dictionary<string, string?>
        {
            ["Callback:AdditionalCustomClaims:0"] = "tenant_id",
            ["Callback:AdditionalCustomClaims:1"] = "org.team"
        }));

        Assert.True(policy.IsAdmittedCustomClaimType("tenant_id"));
        Assert.True(policy.IsAdmittedCustomClaimType("org.team"));
        Assert.True(policy.IsAdmittedCustomClaimType("department"));
        Assert.False(policy.IsAdmittedCustomClaimType("tid"));
    }

    [Fact]
    public void AddIdentityInfrastructure_DropsAListedNameSignaCoreWritesItself()
    {
        var policy = ResolvePolicy(BuildConfiguration(new Dictionary<string, string?>
        {
            ["Callback:AdditionalCustomClaims:0"] = "tenant_id",
            ["Callback:AdditionalCustomClaims:1"] = "sub"
        }));

        Assert.True(policy.IsAdmittedCustomClaimType("tenant_id"));
        Assert.False(policy.IsAdmittedCustomClaimType("sub"));
    }

    /// <summary>
    /// Rows exactly as an older release stored them: every seeded key, no row for this key. The
    /// aggregate still activates, the key materializes as unset, nothing reaches the
    /// configuration, and the policy keeps the built-in names, so the upgrade needs no migration.
    /// </summary>
    [Fact]
    public async Task LegacyAggregate_WithoutTheKeyRow_ActivatesAndKeepsTheBuiltInNamesOnly()
    {
        var (snapshot, entries) = await LoadSnapshotAsync(storedValue: null);

        Assert.True(snapshot.Values.TryGetValue(NormalizedKey, out var unset));
        Assert.False(unset.HasValue);
        Assert.DoesNotContain(entries.Keys, key =>
            key.StartsWith(SystemSettingKeys.CallbackAdditionalCustomClaims, StringComparison.OrdinalIgnoreCase));
        var policy = ResolvePolicy(BuildConfiguration(entries));
        Assert.True(policy.IsAdmittedCustomClaimType("department"));
        Assert.False(policy.IsAdmittedCustomClaimType("tenant_id"));
    }

    [Fact]
    public async Task StoredNames_ReachThePolicyThroughTheActivatedSnapshot()
    {
        var (snapshot, entries) = await LoadSnapshotAsync("""["tenant_id","org.team"]""");

        Assert.True(snapshot.Values.TryGetValue(NormalizedKey, out var stored));
        Assert.Equal("""["tenant_id","org.team"]""", JsonSerializer.Serialize(stored!.GetJson()));
        Assert.Equal("tenant_id", entries[SystemSettingKeys.CallbackAdditionalCustomClaims + ":0"]);
        Assert.Equal("org.team", entries[SystemSettingKeys.CallbackAdditionalCustomClaims + ":1"]);

        var policy = ResolvePolicy(BuildConfiguration(entries));
        Assert.True(policy.IsAdmittedCustomClaimType("tenant_id"));
        Assert.True(policy.IsAdmittedCustomClaimType("org.team"));
        Assert.True(policy.IsAdmittedCustomClaimType("school"));
    }

    /// <summary>
    /// The whole way up: the setting, the composition root, and the real
    /// <see cref="CallbackService"/> it builds. A listed name leaves the callback answer as a
    /// claim and an unlisted one is skipped, which is what a silent fallback to the default policy
    /// would lose.
    /// </summary>
    [Fact]
    public async Task AddIdentityInfrastructure_HandsTheConfiguredPolicyToTheCallbackService()
    {
        var handler = new MockHttpMessageHandler(
            """{"customClaims":{"tenant_id":"t-1","org.team":"platform","unlisted":"x"}}""",
            HttpStatusCode.OK);
        var provider = BuildProvider(
            BuildConfiguration(new Dictionary<string, string?>
            {
                // Only the claim policy is under test here: lift the address gate, which would
                // otherwise resolve the host name.
                ["Callback:AllowPrivateAddresses"] = "true",
                ["Callback:AllowedDomains:0"] = "claims.example.test",
                ["Callback:AdditionalCustomClaims:0"] = "tenant_id",
                ["Callback:AdditionalCustomClaims:1"] = "org.team"
            }),
            services => services.AddSingleton<IHttpClientFactory>(new TestHttpClientFactory(new HttpClient(handler))));

        using (provider)
        using (var scope = provider.CreateScope())
        {
            var callbackService = scope.ServiceProvider.GetRequiredService<ICallbackService>();

            var claims = await callbackService.FetchExternalClaimsAsync(
                "https://claims.example.test/claims",
                Guid.Empty.ToString(),
                TestContext.Current.CancellationToken);

            Assert.Equal(
                ["org.team", "tenant_id"],
                claims.Select(claim => claim.Type).Order(StringComparer.Ordinal));
        }
    }

    /// <summary>
    /// The composition needs the two public-identity keys to agree. Entries that come from an
    /// activated snapshot already carry them; a hand-built configuration gets one consistent pair.
    /// </summary>
    private static IConfiguration BuildConfiguration(IEnumerable<KeyValuePair<string, string?>> entries)
    {
        var values = entries.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.OrdinalIgnoreCase);
        if (!values.ContainsKey("Endpoints:PublicBaseUrl"))
        {
            values["Endpoints:PublicBaseUrl"] = "https://identity.example.test";
            values["Jwt:Issuer"] = "https://identity.example.test";
        }

        return new ConfigurationBuilder().AddInMemoryCollection(values).Build();
    }

    private static CallbackClaimPolicy ResolvePolicy(IConfiguration configuration)
    {
        using var provider = BuildProvider(configuration);
        return provider.GetRequiredService<CallbackClaimPolicy>();
    }

    /// <summary>
    /// The composition root over a configuration, with the real registry and projection code
    /// paths it reaches. <paramref name="configure"/> runs first, so a test can stand in for a
    /// dependency the composition only registers by default.
    /// </summary>
    private static ServiceProvider BuildProvider(
        IConfiguration configuration,
        Action<IServiceCollection>? configure = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        configure?.Invoke(services);
        services.AddIdentityInfrastructure(
            configuration,
            new StubHostEnvironment { EnvironmentName = Environments.Production },
            new DatabaseOptions
            {
                Provider = "PostgreSQL",
                ServerVersion = "15",
                ConnectionString = "Host=localhost;Database=identity;Username=postgres;Password=test"
            },
            new BootstrapMasterKeyProvider("callback-claim-policy-registration-tests-root-secret"));

        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Loads a snapshot through the real shared loader over the real product registry and projects
    /// it. A <c>null</c> stored value omits the row entirely — the corpus an older release
    /// persisted — while any other value stores the list as a normal row.
    /// </summary>
    private static async Task<(ServiceSettingSnapshot Snapshot, IReadOnlyDictionary<string, string?> Entries)> LoadSnapshotAsync(
        string? storedValue)
    {
        var values = InstallationTestSupport.BuildCompletedInstallationValues("callback_claims_admin")
            .Where(pair => storedValue is not null || pair.Key != SystemSettingKeys.CallbackAdditionalCustomClaims)
            .ToDictionary();
        if (storedValue is not null)
        {
            values[SystemSettingKeys.CallbackAdditionalCustomClaims] = storedValue;
        }

        var masterKeyProvider = new BootstrapMasterKeyProvider("callback-claim-policy-activation-tests-root-secret");
        var rootKey = await new MasterKeyRootKeySource(masterKeyProvider).GetRootKeyAsync();
        var registry = SharedSettingComposition.CreateRegistry(isDevelopment: false);
        var serviceId = ServiceId.Parse(ServiceMantleComposition.ServiceIdentifier);
        var rows = values
            .Select(pair =>
            {
                var key = SharedSettingKeys.NormalizedByLegacyKey[pair.Key];
                registry.TryGetDefinition(key, out var definition);
                return new PersistedServiceSettingValue(
                    key,
                    version: 1,
                    definition!.ValueType,
                    definition.IsSensitive
                        ? new SensitiveValueProtector(serviceId, key).Protect(pair.Value, rootKey)
                        : pair.Value);
            })
            .ToList();

        var read = new ServiceSettingSnapshotRead(serviceId, version: 1, rows);
        using var loader = new ServiceSettingSnapshotLoader(
            serviceId,
            new RetiredSettingKeyFilterSource(new FixedSource(read)),
            registry,
            new ServiceSettingCurrentSnapshotAccessor(),
            SharedSettingComposition.CreateRootKeySource(masterKeyProvider));
        var refresh = await loader.RefreshAsync();
        Assert.True(refresh.Succeeded, string.Join(
            ", ", refresh.Errors.Select(error => $"{error.Key}: {error.ErrorCode}")));

        var snapshot = refresh.Snapshot!;
        return (snapshot, SharedSettingProjection.Project(snapshot).ConfigurationEntries);
    }

    private sealed class FixedSource(ServiceSettingSnapshotRead read) : IServiceSettingSnapshotSource
    {
        public ValueTask<ServiceSettingSnapshotRead> LoadAsync(
            ServiceId serviceId, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(read);
    }

    private sealed class StubHostEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ApplicationName { get; set; } = "SignaCore.Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } =
            new NullFileProvider();
    }
}
