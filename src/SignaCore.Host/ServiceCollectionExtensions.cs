using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using ServiceMantle.Audit;
using ServiceMantle.Management;
using ServiceMantle.Persistence.Relational.Stores;
using ServiceMantle.Web.Management;
using SignaCore.Database.RateLimiting;
using SignaCore.Database.Repositories;
using SignaCore.Database;
using SignaCore.Domain.Keys;
using SignaCore.Domain.Services.Ldap;
using SignaCore.Domain.Services.Sms;
using SignaCore.Domain.Services.WeChat;
using SignaCore.Domain.Services;
using SignaCore.Domain.Validators;
using SignaCore.Domain;
using SignaCore.Host.Configuration;
using SignaCore.Host.Http;
using SignaCore.Host.Management;
using SignaCore.Host.Security;
using SignaCore.Host.Services;

namespace SignaCore.Host;

public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Composes the normal application phase. It runs only after the installation state has been
    /// determined and a valid configuration snapshot has been loaded, so every option bound here is
    /// backed by the database rather than by deployment-provided application settings.
    /// </summary>
    /// <param name="databaseOptions">
    /// From the protected bootstrap file. The connection cannot be read from the database it is
    /// needed to open, so it is the one piece of application configuration that stays outside.
    /// </param>
    /// <param name="masterKeyProvider">
    /// Built in the bootstrap phase from the external root secret, and shared with it so migrations,
    /// settings decryption, and RSA key protection all derive from the same root.
    /// </param>
    internal static (JwtOptions JwtOptions, string DbProvider) AddIdentityInfrastructure(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment,
        DatabaseOptions databaseOptions,
        IMasterKeyProvider masterKeyProvider)
    {
        // ---- Database ----
        services.AddSingleton(databaseOptions);

        services.AddDbContext<IdentityDbContext>(
            options =>
            {
                options.UseIdentityDatabase(databaseOptions);
            },
            // The shared ServiceMantle setting store and the Data Protection repository both
            // consume the singleton IDbContextFactory<IdentityDbContext>, so the options must be
            // singleton to avoid a captive dependency. The configuration itself is fixed at
            // composition time.
            optionsLifetime: ServiceLifetime.Singleton);

        // ---- RSA Key Manager ----
        // Where the master key comes from and how private keys are encrypted are two separate
        // concerns; KeyManager only orchestrates the key lifecycle.
        services.AddSingleton(masterKeyProvider);
        services.AddSingleton<IPrivateKeyProtector, AesGcmPrivateKeyProtector>();
        services.AddSingleton<IKeyManager, KeyManager>();

        // ---- JWT Options ----
        var jwtOptions = services.RegisterSingleton(new JwtOptions
        {
            Issuer = configuration["Jwt:Issuer"] ?? "SignaCore",
            Audience = configuration["Jwt:Audience"] ?? "SignaCore.Services",
            TokenExpirationHours = int.Parse(configuration["Jwt:TokenExpirationHours"] ?? "2")
        });
        jwtOptions.Validate();
        // Transport security is a deployment decision (ADR 0008): the issuer must be an absolute
        // http or https URL — nothing more — and it must equal the public base URL, because every
        // conforming client compares the `iss` claim with the URL it fetched discovery from.
        if (!Uri.TryCreate(jwtOptions.Issuer, UriKind.Absolute, out var issuerUri)
            || (issuerUri.Scheme != Uri.UriSchemeHttp && issuerUri.Scheme != Uri.UriSchemeHttps))
        {
            throw new InvalidOperationException(
                "Jwt:Issuer must be an absolute http or https URL.");
        }
        var publicBaseUrl = configuration[PublicOrigin.ConfigurationKey];
        if (!string.IsNullOrWhiteSpace(publicBaseUrl) &&
            !string.Equals(
                jwtOptions.Issuer.TrimEnd('/'),
                publicBaseUrl.Trim().TrimEnd('/'),
                StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"Jwt:Issuer must match {PublicOrigin.ConfigurationKey}.");
        }

        // ---- Token Service ----
        services.AddSingleton<ITokenService, JwtTokenService>();
        // The standalone PS-13 constructor of the interactive access token: pure and stateless,
        // so it shares the ITokenService singleton lifetime; no current grant reads it.
        services.AddSingleton<IInteractiveAccessTokenFactory, InteractiveAccessTokenFactory>();
        // The standalone PS-12 constructor of the interactive ID token: same pure shape and
        // lifetime, with a fully separate claim and type policy.
        services.AddSingleton<IInteractiveIdTokenFactory, InteractiveIdTokenFactory>();

        // ---- Password Hasher ----
        services.RegisterPasswordHashingDefaults(configuration);

        // ---- Refresh Token Options ----
        var refreshTokenOptions = services.RegisterSingleton(new RefreshTokenOptions
        {
            RefreshTokenExpirationDays = int.Parse(configuration["RefreshToken:ExpirationDays"] ?? "7")
        });
        refreshTokenOptions.Validate();

        // ---- LDAP / Active Directory ----
        var ldapOptions = configuration.GetSection(LdapOptions.SectionName).Get<LdapOptions>() ?? new LdapOptions();
        ldapOptions.Validate();
        services.AddSingleton(ldapOptions);
        services.AddSingleton<ILdapDirectoryClient, ActiveDirectoryClient>();
        services.AddScoped<ILdapAccountService, LdapAccountService>();

        // ---- Claims Resolver ----
        services.AddScoped<ClaimsResolver>();

        // ---- Callback Service ----
        var callbackAllowedDomains = configuration.GetSection("Callback:AllowedDomains").Get<string[]>() ?? [];
        var callbackAllowPrivateAddresses = configuration.GetValue(
            "Callback:AllowPrivateAddresses",
            environment.IsDevelopment());
        // Off by default since ADR 0008: transport is a deployment decision, and the SSRF gates
        // (allowed domains, private-address refusal) carry the real protection.
        var callbackRequireHttps = configuration.GetValue("Callback:RequireHttps", false);
        services.AddSingleton(new CallbackUrlValidator(
            callbackAllowedDomains,
            callbackAllowPrivateAddresses,
            callbackRequireHttps));
        // The custom claim names a callback may use beyond the ones every deployment admits. Read
        // once at startup: like every managed setting, a change takes effect after a restart.
        var callbackAdditionalCustomClaims = configuration.GetSection("Callback:AdditionalCustomClaims").Get<string[]>() ?? [];
        services.AddSingleton(new CallbackClaimPolicy(callbackAdditionalCustomClaims));
        services.AddHttpClient("Callback", client =>
            {
                client.Timeout = TimeSpan.FromSeconds(IdentityConstants.CallbackTimeoutSeconds);
                client.MaxResponseContentBufferSize = 64 * 1024;
            })
            .ConfigurePrimaryHttpMessageHandler(() =>
                CallbackHttpMessageHandler.Create(callbackAllowPrivateAddresses));
        services.AddScoped<ICallbackService, CallbackService>();

        // ---- SMS OTP Services ----
        var smsOptions = configuration.GetSection(SmsOptions.SectionName).Get<SmsOptions>() ?? new SmsOptions();
        // The database-projected configuration is the only source; the retired flat-named
        // environment variables (SMS_BYPASS_CODE, SMS_OTP_HMAC_KEY, SMS_BYPASS_PHONES) are
        // reported by LegacyGuard instead of being read here.
        smsOptions.BypassCode = configuration["Sms:BypassCode"];
        smsOptions.BypassPhones = ResolveBypassPhones(configuration);
        smsOptions.OtpHmacKey = configuration["Sms:OtpHmacKey"];
        if (environment.IsDevelopment() && string.IsNullOrWhiteSpace(smsOptions.OtpHmacKey))
            smsOptions.OtpHmacKey = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        if (environment.IsDevelopment() && smsOptions.Profiles.Count == 0)
            smsOptions.Profiles["development"] = new SmsProviderProfile { Provider = SmsProviderNames.Logging };
        smsOptions.Validate(environment.IsDevelopment());
        services.AddSingleton(smsOptions);
        services.AddScoped<IOtpService, DbOtpService>();
        // Logging is development-only; production profiles resolve to a real cloud provider.
        services.AddSingleton<ISmsSender, AlibabaCloudSmsSender>();
        services.AddSingleton<ISmsSender, TencentCloudSmsSender>();
        if (environment.IsDevelopment()) services.AddSingleton<ISmsSender, LoggingSmsSender>();
        services.AddSingleton<SmsSenderResolver>();
        services.AddScoped<ISmsAdmissionService, SmsAdmissionService>();

        // ---- WeChat API Client ----
        var wechatOptions = services.RegisterSingleton(new WechatOptions
        {
            AppId = configuration["WeChat:AppId"] ?? string.Empty,
            AppSecret = configuration["WeChat:AppSecret"] ?? string.Empty,
            ApiBaseUrl = configuration["WeChat:ApiBaseUrl"] ?? "https://api.weixin.qq.com"
        });
        wechatOptions.Validate();
        services.AddHttpClient<IWechatApiClient, WechatApiClient>(client =>
        {
            client.BaseAddress = new Uri(wechatOptions.ApiBaseUrl);
            client.Timeout = TimeSpan.FromSeconds(10);
        });
        services.AddScoped<IWechatAdmissionService, WechatAdmissionService>();

        // ---- Repository Layer ----
        services.AddScoped<IAccountRepository, AccountRepository>();
        services.AddScoped<IPasswordCredentialRepository, PasswordCredentialRepository>();
        services.AddScoped<IUserLoginRepository, UserLoginRepository>();
        services.AddScoped<IRefreshTokenRepository, RefreshTokenRepository>();
        services.AddScoped<IAppRegistrationRepository, AppRegistrationRepository>();
        services.AddScoped<IAppExchangeTrustRepository, AppExchangeTrustRepository>();
        services.AddScoped<ISecurityKeyRepository, SecurityKeyRepository>();
        services.AddScoped<IOtpRepository, OtpRepository>();
        services.AddScoped<ILoginAttemptRepository, LoginAttemptRepository>();
        services.AddScoped<ILoginHistoryRepository, LoginHistoryRepository>();
        services.AddScoped<IAuthorizationRequestRepository, AuthorizationRequestRepository>();
        services.AddScoped<IIdentitySessionRepository, IdentitySessionRepository>();
        services.AddScoped<IAuthorizationCodeRepository, AuthorizationCodeRepository>();
        services.AddScoped<IAuditService, AuditService>();
        // The shared management-audit writer and query service stage onto (and read from) the same
        // scoped IdentityDbContext as the repositories and the unit of work above, so a staged
        // audit row commits with the caller's single SaveChanges.
        services.AddScoped<IManagementAuditWriter, EfCoreManagementAuditWriter<IdentityDbContext>>();
        services.AddScoped<IManagementAuditQueryService, EfCoreManagementAuditQueryService<IdentityDbContext>>();
        services.AddScoped<IOidcAuthorizationRequestValidator, OidcAuthorizationRequestValidator>();
        services.AddScoped<IAuthorizationRequestStore, AuthorizationRequestStore>();
        services.AddScoped<IIdentitySessionStore, IdentitySessionStore>();
        services.AddScoped<IAuthorizationCodeStore, AuthorizationCodeStore>();
        services.AddScoped<IRefreshTokenFamilyStore, RefreshTokenFamilyStore>();
        services.AddScoped<ILogoutRequestRepository, LogoutRequestRepository>();
        services.AddScoped<ILogoutRequestStore, LogoutRequestStore>();
        services.AddScoped<IUnitOfWork, EfCoreUnitOfWork>();

        // ---- Gateway Validation Service ----
        // The verification cache and BCrypt concurrency gate are shared across request scopes;
        // the validation service itself stays scoped with its request-bound repository.
        services.AddSingleton<AppSecretVerificationCache>();
        services.AddScoped<GatewayValidationService>();

        // ---- Shared admin login state commit path (legacy console + management session) ----
        services.AddScoped<AdminLoginStateRecorder>();

        // ---- Browser OIDC login failure commit path (canonical EV-17) ----
        services.AddScoped<OidcLoginFailureRecorder>();

        // ---- Scope-controlled OIDC UserInfo read (AC-08), standalone validation pipeline ----
        services.AddScoped<OidcUserInfo>();

        // ---- Browser OIDC login success commit path (canonical EV-01) ----
        services.AddScoped<OidcLoginCompletion>();

        // ---- Browser SMS send route unit (canonical EV-35) ----
        services.AddScoped<OidcSmsCodeSend>();

        // ---- Browser SMS login success and failure commit paths (canonical EV-36/EV-37) ----
        services.AddScoped<OidcSmsLoginCompletion>();
        services.AddScoped<OidcSmsLoginFailureRecorder>();
        services.AddScoped<OidcAuthorizationSessionReuse>();
        services.AddScoped<LogoutPreparationScope>();
        services.AddScoped<IdentityDbContext>(provider =>
        {
            var options = provider.GetRequiredService<DbContextOptions<IdentityDbContext>>();
            if (provider.GetRequiredService<LogoutPreparationScope>().IsActive)
            {
                options = new DbContextOptionsBuilder<IdentityDbContext>(options)
                    .UseLoggerFactory(Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance)
                    .Options;
            }
            return new IdentityDbContext(options);
        });
        services.AddScoped<OidcLogoutPreparation>();
        services.AddScoped<OidcLogoutCompletion>();
        services.AddScoped<OidcStandardLogout>();

        // ---- User Query Service ----
        services.AddScoped<IUserQueryService, UserQueryService>();

        // ---- Refresh Token Service ----
        services.AddScoped<IRefreshTokenService, RefreshTokenService>();
        services.AddScoped<IAccountLoginInfoService, AccountLoginInfoService>();

        // ---- Rate Limiting (ASP.NET Core built-in) ----
        // The size-bounded cache behind the interactive OIDC partition resolver (#304).
        services.AddMemoryCache();
        // PostgreSQL replicas count the six interactive OIDC policies in one shared PS-24 budget
        // (#71). The store owns a private data source outside every EF retry strategy; the
        // container disposes it. SQLite registers neither and keeps the in-process windows.
        var sharedOidcBudget = SharedOidcRateLimiting.IsEnabled(databaseOptions);
        if (sharedOidcBudget)
        {
            services.AddSingleton<IOidcRateLimitStore>(_ => new PostgreSqlOidcRateLimitStore(databaseOptions));
            services.AddSingleton(_ => new OidcRateLimitPartitioner(masterKeyProvider));
        }

        // Per-IP fixed window limiter: 100 requests per 60 seconds per client IP.
        // /health, /metrics and both JWKS routes are exempt (have their own limits or are infra).
        services.AddRateLimiter(options =>
        {
            // The interactive OIDC endpoint classes (issue #304): one fixed-window policy each,
            // budgeted by the IdentityConstants constants. The six classes are partitioned between
            // resolved registered clients and the source network; the browser SMS send route
            // (#444) is partitioned by the source network only (PS-24). The policies take effect
            // through [EnableRateLimiting] on the endpoint classes; the partition resolver
            // middleware stages the registered-client resolution ahead of the limiter. No queue:
            // overload fails fast with the fixed OIDC rejection shape.
            foreach (var (policy, budget, partitionKey) in new (string, int, Func<HttpContext, string>)[]
                     {
                         (OidcRateLimitPolicies.Authorize, IdentityConstants.OidcAuthorizeRateLimitPerMinute, OidcRateLimitPolicies.PartitionKey),
                         (OidcRateLimitPolicies.Login, IdentityConstants.OidcLoginRateLimitPerMinute, OidcRateLimitPolicies.PartitionKey),
                         (OidcRateLimitPolicies.Token, IdentityConstants.OidcTokenRateLimitPerMinute, OidcRateLimitPolicies.PartitionKey),
                         (OidcRateLimitPolicies.UserInfo, IdentityConstants.OidcUserInfoRateLimitPerMinute, OidcRateLimitPolicies.PartitionKey),
                         (OidcRateLimitPolicies.Logout, IdentityConstants.OidcLogoutRateLimitPerMinute, OidcRateLimitPolicies.PartitionKey),
                         (OidcRateLimitPolicies.Revoke, IdentityConstants.OidcRevokeRateLimitPerMinute, OidcRateLimitPolicies.PartitionKey),
                         (OidcRateLimitPolicies.SmsCode, IdentityConstants.OidcSmsCodeRateLimitPerMinute, OidcRateLimitPolicies.SourceNetworkKey)
                     })
            {
                if (sharedOidcBudget)
                {
                    // One lightweight limiter per policy and partition: the raw partition key is
                    // turned into its digest once, and each admission is one store call. The
                    // budget itself is the fixed PS-24 table, not a limiter option. The partition
                    // factory captures only the singletons, never the request.
                    options.AddPolicy(policy, httpContext =>
                    {
                        var store = httpContext.RequestServices.GetRequiredService<IOidcRateLimitStore>();
                        var partitioner = httpContext.RequestServices.GetRequiredService<OidcRateLimitPartitioner>();
                        return System.Threading.RateLimiting.RateLimitPartition.Get(
                            partitionKey(httpContext),
                            key => new SharedOidcBudgetRateLimiter(
                                store,
                                policy,
                                partitioner.Digest(key)));
                    });
                    continue;
                }

                options.AddPolicy(policy, httpContext =>
                    System.Threading.RateLimiting.RateLimitPartition.GetFixedWindowLimiter(
                        partitionKey(httpContext),
                        _ => new System.Threading.RateLimiting.FixedWindowRateLimiterOptions
                        {
                            AutoReplenishment = true,
                            PermitLimit = budget,
                            Window = TimeSpan.FromMinutes(1),
                            QueueLimit = 0
                        }));
            }

            options.AddPolicy("sms-code", httpContext =>
            {
                // The limiter deliberately runs before authentication so invalid credentials cannot
                // bypass it. AppId is only a partition hint here; authorization still validates it.
                var appId = httpContext.GetAppId() ?? "unknown";
                var clientIp = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
                return System.Threading.RateLimiting.RateLimitPartition.GetFixedWindowLimiter(
                    $"{appId}|{clientIp}",
                    _ => new System.Threading.RateLimiting.FixedWindowRateLimiterOptions
                    {
                        AutoReplenishment = true,
                        PermitLimit = 10,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0
                    });
            });
            // The setup completion entry is owned by the shared ServiceMantle setup group and is
            // rate-limited by its own policy; a configured, completed installation only ever
            // receives the fixed 409 replay answer from it.
            options.AddFixedWindowLimiter("default", opt =>
            {
                opt.AutoReplenishment = true;
                opt.PermitLimit = 100;
                opt.Window = TimeSpan.FromSeconds(60);
            });
            var globalLimiter = System.Threading.RateLimiting.PartitionedRateLimiter.Create<
                Microsoft.AspNetCore.Http.HttpContext,
                string>(httpContext =>
            {
                var path = httpContext.Request.Path.Value ?? string.Empty;
                // Exempt infrastructure endpoints from global rate limiting. The health paths are
                // the deployed probe contract, spelled literally because the shared ServiceMantle
                // endpoints own them now.
                if (path == "/health" || path == "/health/live" ||
                    path == "/health/ready" || path == "/metrics" ||
                    WellKnownEndpoints.IsJwks(path))
                {
                    return System.Threading.RateLimiting.RateLimitPartition.GetNoLimiter(
                        "infrastructure");
                }

                var remoteIp = httpContext.Connection.RemoteIpAddress ?? System.Net.IPAddress.Loopback;
                return System.Threading.RateLimiting.RateLimitPartition.GetFixedWindowLimiter(
                    $"client:{remoteIp}",
                    _ => new System.Threading.RateLimiting.FixedWindowRateLimiterOptions
                    {
                        AutoReplenishment = true,
                        PermitLimit = 100,
                        Window = TimeSpan.FromSeconds(60)
                    });
            });
            // The shared budget only decides asynchronously; the wrapper keeps the global limiter
            // at one permit per request on those endpoints (see SharedOidcBudgetAwareGlobalLimiter).
            options.GlobalLimiter = sharedOidcBudget
                ? new SharedOidcBudgetAwareGlobalLimiter(globalLimiter)
                : globalLimiter;
            options.OnRejected = async (context, cancellationToken) =>
            {
                // A shared budget store that could not decide answers 503: the request is refused
                // like an overload, but it is not a budget verdict. Nothing about the failure is
                // written to the response.
                var storeUnavailable = SharedOidcRateLimiting.IsStoreUnavailable(context.Lease);
                context.HttpContext.Response.StatusCode = storeUnavailable
                    ? StatusCodes.Status503ServiceUnavailable
                    : StatusCodes.Status429TooManyRequests;
                context.HttpContext.Response.ContentType = "application/json";
                // The interactive OIDC endpoint classes answer with their own fixed shape: no
                // redirect, no partition key, no request value (issue #304). Whichever limiter
                // fired on one of those endpoints, the answer is the same fixed body.
                var smsCodeEndpoint = OidcRateLimitPolicies.IsSmsCodeEndpoint(context.HttpContext);
                if (smsCodeEndpoint)
                {
                    // Only the browser SMS send route counts its limiter refusals (429 or 503) as
                    // the closed rate_limited outcome; the other classes keep their metrics as-is.
                    context.HttpContext.RequestServices.GetRequiredService<AuthMetrics>().RecordOidcEndpointOutcome(
                        AuthMetrics.OidcMetricEndpoints.LoginSmsCode,
                        AuthMetrics.RateLimitedOutcome);
                }

                if (storeUnavailable
                    || smsCodeEndpoint
                    || OidcRateLimitPolicies.IsInteractiveEndpoint(context.HttpContext.Request.Path))
                {
                    context.HttpContext.Response.Headers.CacheControl = "no-store";
                    await context.HttpContext.Response.WriteAsync(
                        OidcRateLimitPolicies.RejectionBody,
                        cancellationToken);
                    return;
                }

                await context.HttpContext.Response.WriteAsync(
                    """{"status":429,"title":"Too Many Requests","detail":"Rate limit exceeded. Please try again later."}""",
                    cancellationToken);
            };
        });

        // ---- Validators (Auto-registered) ----
        services.AddScoped<IIdentityValidator, PasswordValidator>();
        services.AddScoped<IIdentityValidator, SmsValidator>();
        services.AddScoped<IIdentityValidator, WechatValidator>();
        services.AddScoped<IIdentityValidator, LdapValidator>();

        // ---- Validator Factory (auto-builds dictionary from injected validators) ----
        services.AddScoped<ValidatorFactory>();

        services.AddScoped<AccessTokenDelegation>();

        // ---- Internal authorization_code redemption (AC-06), outside the validator factory ----
        services.AddScoped<AuthorizationCodeRedemption>();

        // ---- Interactive refresh family rotation (EV-29–EV-32), dispatched by digest marker ----
        services.AddScoped<InteractiveRefreshRotation>();

        // ---- Background Cleanup Service ----
        services.AddHostedService<CleanupWorker>();

        var adminWebOrigins = configuration.GetSection(SystemSettingKeys.AdminWebAllowedOrigins)
            .Get<string[]>() ?? Array.Empty<string>();
        services.AddSingleton(new AdminIdentityOptions
        {
            Username = configuration[SystemSettingKeys.AdminUsername]?.Trim() ?? string.Empty
        });

        // ---- Management bearer session lifecycle (#360 stage 2) ----
        // The management bearer scheme validates through it; BearerSessionEndpoints issues and
        // revokes the credentials. CleanupWorker runs its expiry segment. Each operation uses its own non-retrying context, never the request-scoped one.
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<IManagementBearerSessionRepository, ManagementBearerSessionRepository>();
        services.AddSingleton<BearerSessionService>();
        services.AddSingleton<IManagementBearerSessionCleanup>(
            serviceProvider => serviceProvider.GetRequiredService<BearerSessionService>());

        services.AddCors(options =>
        {
            options.AddPolicy("AdminWeb", policy =>
            {
                string[] origins;
                if (adminWebOrigins.Length == 0)
                {
                    if (environment.IsDevelopment())
                    {
                        origins = new[] { "http://localhost:5002", "http://localhost:5003", "http://localhost:5173" };
                    }
                    else
                    {
                        // Production has to configure AdminWeb:AllowedOrigins explicitly, or CORS
                        // stays off.
                        origins = Array.Empty<string>();
                    }
                }
                else
                {
                    origins = adminWebOrigins;
                }

                if (origins.Length > 0)
                {
                    policy.WithOrigins(origins)
                        .AllowAnyHeader()
                        .AllowAnyMethod()
                        // A cross-origin console cannot read response headers beyond the
                        // CORS-safelisted set; the product running-version header on the shared
                        // settings query is the one custom header the console needs to read.
                        .WithExposedHeaders(RunningConfigurationVersionHeaderMiddleware.HeaderName)
                        .AllowCredentials();
                }
                else
                {
                    // With no origins, only simple requests are allowed and no credentials are
                    // carried.
                    policy.AllowAnyHeader()
                        .AllowAnyMethod();
                }
            });
        });

        // The identity cookie payload format is pinned to the explicit identity purpose before the
        // scheme registration: the framework post-configuration only fills a format still unset.
        services.AddSingleton<IPostConfigureOptions<CookieAuthenticationOptions>,
            IdentitySessionCookiePostConfigureOptions>();

        // The login form antiforgery pair (canonical PS-19) is SignaCore-owned and
        // principal-independent: it rides the same fixed ServiceMantle discriminator and shared
        // encrypted key ring with its own purpose, and ASP.NET Core's IAntiforgery — whose tokens
        // bind to the default-populated HttpContext.User — is deliberately never registered.
        services.AddSingleton<ILoginAntiforgeryService, LoginAntiforgeryService>();

        // The default schemes belong to the shared ServiceMantle management cookie, registered by
        // AddSignaCoreManagementSession after this method (see Program.cs); this call contributes
        // only the non-interactive schemes below.
        services.AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, GatewayAppAuthenticationHandler>(
                GatewayAppAuthenticationDefaults.Scheme,
                _ => { })
            .AddScheme<AuthenticationSchemeOptions, OAuthClientAuthenticationHandler>(
                OAuthClientAuthenticationDefaults.Scheme,
                _ => { })
            // The isolated identity cookie scheme (canonical PS-18): a host-only secure carrier for
            // the opaque identity-session id. It deliberately sets no Data Protection application
            // name — the fixed ServiceMantle discriminator and the shared encrypted key ring stay
            // in effect — and is separated from the management cookie solely by its own purpose.
            .AddCookie(IdentitySessionDefaults.AuthenticationScheme, options =>
            {
                options.ForwardDefaultSelector = IdentityCookieProfile.Forward;
                options.Cookie.Name = IdentitySessionDefaults.CookieName;
                options.Cookie.HttpOnly = true;
                options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                options.Cookie.SameSite = SameSiteMode.Lax;
                options.Cookie.Path = "/";
                options.Cookie.Domain = null;
                options.Cookie.IsEssential = true;
            })
            .AddCookie(IdentityCookieProfile.HttpScheme, options =>
            {
                options.ForwardDefaultSelector = context => IdentityCookieProfile.Resolve(context)?.PlainHttp == true
                    ? null : IdentityCookieProfile.UnavailableScheme;
                options.Cookie.Name = IdentityCookieProfile.HttpIdentityCookie;
                options.Cookie.HttpOnly = true;
                options.Cookie.SecurePolicy = CookieSecurePolicy.None;
                options.Cookie.SameSite = SameSiteMode.Lax;
                options.Cookie.Path = "/";
                options.Cookie.Domain = null;
                options.Cookie.IsEssential = true;
            })
            .AddScheme<AuthenticationSchemeOptions, UnavailableIdentitySessionHandler>(IdentityCookieProfile.UnavailableScheme, _ => { })
            .AddJwtBearer(JwtBearerDefaults.AuthenticationScheme, options =>
            {
                options.Events = new JwtBearerEvents
                {
                    OnMessageReceived = async context =>
                    {
                        var authorization = context.Request.Headers.Authorization.ToString();
                        const string bearerPrefix = "Bearer ";
                        if (!authorization.StartsWith(bearerPrefix, StringComparison.OrdinalIgnoreCase))
                        {
                            return;
                        }

                        var compactToken = authorization[bearerPrefix.Length..].Trim();
                        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler();
                        if (!handler.CanReadToken(compactToken))
                        {
                            return;
                        }

                        string? keyId;
                        try
                        {
                            keyId = handler.ReadJwtToken(compactToken).Header.Kid;
                        }
                        catch (ArgumentException)
                        {
                            return;
                        }

                        if (string.IsNullOrEmpty(keyId))
                        {
                            return;
                        }

                        var manager = context.HttpContext.RequestServices.GetRequiredService<IKeyManager>();
                        if (manager.GetValidationKeys().Any(key =>
                                string.Equals(key.KeyId, keyId, StringComparison.Ordinal)))
                        {
                            return;
                        }

                        await manager.ForceRefreshKeysAsync(context.HttpContext.RequestAborted);
                    }
                };
                options.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidateAudience = true,
                    ValidateLifetime = true,
                    ValidTypes = [JwtTokenService.AccessTokenType],
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                    ValidateIssuerSigningKey = true,
                    ValidIssuer = jwtOptions.Issuer,
                    ClockSkew = TimeSpan.FromSeconds(30),
                    // This scheme serves only this service's own /api/profile/*, which is the user
                    // self-service API and belongs to no single application: a user should be able
                    // to manage their own profile with a token issued for any registered
                    // application. So what is decided here is really "did we sign this token?"
                    // rather than audience authorization — it admits the deployment-level shared
                    // audience, or an aud that matches the client_id inside the same token (under
                    // PerApplication mode the two are equal, which amounts to accepting every token
                    // we signed ourselves).
                    //
                    // Note that this does not weaken the goal of AudienceMode. Audience isolation
                    // exists to stop a *downstream service* from taking A's token as B's, and a
                    // downstream service validates with its own ValidAudience, which does not come
                    // through here. Application-level authorization proper is decided by the
                    // client_id claim (see the WeChat binding scope in ProfileController).
                    // See docs/overview/StandardsConformance.md for the details.
                    AudienceValidator = (audiences, securityToken, _) =>
                    {
                        var clientId = securityToken switch
                        {
                            Microsoft.IdentityModel.JsonWebTokens.JsonWebToken token =>
                                token.TryGetPayloadValue<string>(IdentityConstants.ClaimClientId, out var value) ? value : null,
                            System.IdentityModel.Tokens.Jwt.JwtSecurityToken jwt =>
                                jwt.Payload.TryGetValue(IdentityConstants.ClaimClientId, out var value) ? value as string : null,
                            _ => null
                        };
                        return audiences.Any(audience =>
                            string.Equals(audience, jwtOptions.Audience, StringComparison.Ordinal)
                            || (clientId != null && string.Equals(audience, clientId, StringComparison.Ordinal)));
                    }
                };
            });
        services.AddSingleton<IAuthorizationHandler, IdentitySessionHandler>();
        services.AddScoped<IIdentitySessionCookieReader, IdentitySessionCookieReader>();
        services.AddAuthorizationBuilder()
            .AddPolicy(GatewayAppAuthenticationDefaults.Policy, policy =>
            {
                policy.AddAuthenticationSchemes(GatewayAppAuthenticationDefaults.Scheme);
                policy.RequireAuthenticatedUser();
            })
            .AddPolicy(OAuthClientAuthenticationDefaults.Policy, policy =>
            {
                policy.AddAuthenticationSchemes(OAuthClientAuthenticationDefaults.Scheme);
                policy.RequireAuthenticatedUser();
            })
            .AddPolicy("AdminSession", policy =>
            {
                // The admin console rides the management selector: the shared ServiceMantle
                // management cookie, or the management bearer when the request carries an
                // Authorization header, plus the shared requirement that the principal resolves to
                // one legitimate operator holding the Admin permission.
                policy.AddAuthenticationSchemes(BearerAuthenticationDefaults.SelectorScheme);
                policy.RequireAuthenticatedUser();
                policy.AddRequirements(new ManagementPermissionRequirement(ManagementPermission.Admin));
            })
            .AddPolicy(IdentitySessionDefaults.Policy, policy =>
            {
                // The identity path rides only the isolated identity cookie scheme (canonical
                // PS-18): the explicit scheme plus the session-id requirement keep the
                // default-populated management user out of every identity authorization decision,
                // and the identity principal never resolves to a management operator.
                policy.AddAuthenticationSchemes(IdentitySessionDefaults.AuthenticationScheme);
                policy.RequireAuthenticatedUser();
                policy.AddRequirements(new IdentitySessionRequirement());
            })
            .AddPolicy(BearerAuthenticationDefaults.Policy, policy =>
            {
                policy.AddAuthenticationSchemes(BearerAuthenticationDefaults.AuthenticationScheme);
                policy.RequireAuthenticatedUser();
                policy.AddRequirements(new ManagementPermissionRequirement(ManagementPermission.Admin));
            })
            .AddPolicy(GatewayAppAuthenticationDefaults.OpsPolicy, policy =>
            {
                policy.AddAuthenticationSchemes(BearerAuthenticationDefaults.SelectorScheme);
                policy.RequireAuthenticatedUser();
                policy.AddRequirements(new ManagementPermissionRequirement(ManagementPermission.Admin));
            })
            .AddPolicy("UserProfile", policy =>
            {
                policy.RequireAuthenticatedUser();
                policy.AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme);
            });

        services.AddEndpointsApiExplorer();
        services.AddSwaggerGen(c =>
        {
            c.SwaggerDoc("v1", new() { Title = "Identity Service API", Version = "v1" });
        });

        services.AddControllers();

        // ---- Auth Metrics ----
        services.AddSingleton<AuthMetrics>();
        // The five bounded retention gauges of the interactive OIDC artifacts (#305): sampled at
        // collection time from the database, closed provider label, never protocol-relevant.
        services.AddSingleton<Metrics.OidcRetentionGauges>();

        return (jwtOptions, databaseOptions.Provider);
    }

    private static T RegisterSingleton<T>(this IServiceCollection services, T options) where T : class
    {
        services.AddSingleton(options);
        return options;
    }

    /// <summary>
    /// Password hashing and policy. Setup Mode needs both to create the initial administrator, so
    /// they are registered separately from the rest of the application phase.
    /// </summary>
    internal static IServiceCollection RegisterPasswordHashingDefaults(
        this IServiceCollection services,
        IConfiguration? configuration = null)
    {
        services.AddSingleton(new PasswordHasherOptions
        {
            WorkFactor = configuration?.GetValue(
                SystemSettingKeys.PasswordHasherWorkFactor,
                IdentityConstants.BCryptWorkFactor) ?? IdentityConstants.BCryptWorkFactor
        });
        services.AddSingleton<IPasswordHasher, BCryptPasswordHasher>();
        services.AddSingleton<PasswordDecoyHash>();
        services.AddSingleton<BcryptWorkGate>();
        services.AddSingleton<IPasswordPolicy, DefaultPasswordPolicy>();
        return services;
    }

    /// <summary>
    /// Resolves the SMS bypass allow-list. The configuration section holds either a JSON array
    /// (as the database snapshot and Consul KV provide) or a comma-separated string; both forms
    /// are supported.
    /// An empty list is returned when it is not configured, and then <c>SmsValidator</c> admits no
    /// number at all, even with a BypassCode configured.
    /// </summary>
    internal static IReadOnlyList<string> ResolveBypassPhones(IConfiguration configuration)
    {
        var section = configuration.GetSection("Sms:BypassPhones");

        var rawValues = section.GetChildren().Any()
            ? section.Get<string[]>() ?? []
            : (section.Value ?? string.Empty)
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        return rawValues
            .Select(static phone => phone.Trim())
            .Where(static phone => phone.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }

}
