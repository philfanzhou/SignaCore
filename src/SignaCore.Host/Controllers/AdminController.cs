using System.Linq.Expressions;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using SignaCore.Domain;
using SignaCore.Domain.Models;
using SignaCore.Domain.Services;
using ServiceMantle.Audit;
using SignaCore.Domain.Services.Ldap;
using SignaCore.Domain.Services.Sms;
using SignaCore.Domain.Services.WeChat;
using SignaCore.Domain.Validators;
using SignaCore.Host.Audit;
using SignaCore.Host.Http;
using SignaCore.Host.Management;
using SignaCore.Host.Models;
using SignaCore.Host.Services;

namespace SignaCore.Host.Controllers;

[Route("api/admin")]
[ApiController]
public class AdminController : ControllerBase
{
    private readonly ILogger<AdminController> _logger;
    private readonly OperatorReader _operatorReader;

    // The operator reader is an internal type, so it comes from the request scope rather than from
    // a declared constructor parameter — MVC activates controllers through a public constructor.
    public AdminController(ILogger<AdminController> logger, IServiceProvider services)
    {
        _logger = logger;
        _operatorReader = services.GetRequiredService<OperatorReader>();
    }

    /// <summary>
    /// Deactivates one application access row and revokes the refresh tokens it issued inside a
    /// single retryable transaction, so the access flag, the revocations and the audit entry commit
    /// or roll back together.
    /// </summary>
    /// <remarks>
    /// The tokens are revoked with a conditional set-based update instead of tracked per-row
    /// updates: <c>CleanupWorker</c> concurrently deletes expired-or-revoked rows, so a row loaded
    /// here can be gone by the time the change is saved, which would fail the whole request with a
    /// concurrency exception instead of skipping the row. The access row is reloaded inside the
    /// transaction because a retry restarts from a cleared change tracker.
    /// </remarks>
    /// <returns><c>false</c> when the access row no longer exists; the caller reports that as 404.</returns>
    private static async Task<bool> RevokeAppAccessAsync<TAccess>(
        IdentityDbContext dbContext,
        Guid accessId,
        Action<TAccess> deactivate,
        Expression<Func<RefreshTokenEntity, bool>> issuedTokens,
        Func<CancellationToken, Task> stageAuditAsync,
        CancellationToken cancellationToken)
        where TAccess : class
    {
        return await dbContext.ExecuteTransactionalAsync(async (transaction, operationCancellationToken) =>
        {
            var access = await dbContext.Set<TAccess>().FirstOrDefaultAsync(
                item => EF.Property<Guid>(item, "Id") == accessId, operationCancellationToken);
            if (access == null)
            {
                await transaction.RollbackAsync(operationCancellationToken);
                dbContext.ChangeTracker.Clear();
                return false;
            }

            deactivate(access);
            await dbContext.RefreshTokens
                .Where(issuedTokens)
                .ExecuteUpdateAsync(
                    setters => setters.SetProperty(token => token.IsRevoked, true), operationCancellationToken);
            await stageAuditAsync(operationCancellationToken);
            await dbContext.SaveChangesAsync(operationCancellationToken);
            await transaction.CommitAsync(operationCancellationToken);
            return true;
        }, cancellationToken);
    }

    [HttpGet("session/me")]
    [Authorize(Policy = "AdminSession")]
    public IActionResult GetCurrentSession()
    {
        var (actorId, actorName) = GetAdminIdentity();
        return Ok(new AdminSessionResponse(
            actorId?.ToString() ?? string.Empty,
            actorName ?? string.Empty,
            true));
    }

    [HttpGet("users")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> GetUsers(
        [FromQuery] string? username,
        [FromQuery] string? phone,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        [FromServices] IUserQueryService userQueryService,
        CancellationToken cancellationToken = default)
    {
        var paging = PageRequest.Normalize(page, pageSize);

        var (users, total) = await userQueryService.SearchUsersAsync(username, phone, paging.Page, paging.PageSize, cancellationToken);

        return Ok(new PagedResponse<UserListItemResponse>(users, total, paging.Page, paging.PageSize));
    }

    [HttpPost("users")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> CreateUser(
        [FromBody] AdminCreateUserRequest request,
        [FromServices] IPasswordPolicy passwordPolicy,
        [FromServices] IPasswordHasher passwordHasher,
        [FromServices] IAccountRepository accountRepository,
        [FromServices] IPasswordCredentialRepository passwordCredentialRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
        {
            return BadRequest(new ErrorResponse("Username and password cannot be empty."));
        }

        if (!passwordPolicy.Validate(request.Password, out var policyError))
        {
            return BadRequest(new ErrorResponse(policyError));
        }

        if (await passwordCredentialRepository.ExistsByUsernameAsync(request.Username, cancellationToken))
        {
            return BadRequest(new ErrorResponse("Username already exists."));
        }

        var account = new AccountEntity
        {
            Id = Guid.NewGuid(),
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            Remark = request.Remark?.Trim(),
            Nickname = request.Nickname?.Trim()
        };
        await accountRepository.AddAsync(account, cancellationToken);

        var credential = new PasswordCredentialEntity
        {
            Id = Guid.NewGuid(),
            AccountId = account.Id,
            Username = request.Username.Trim(),
            PasswordHash = passwordHasher.HashPassword(request.Password),
            CreatedAt = DateTimeOffset.UtcNow
        };
        await passwordCredentialRepository.AddAsync(credential, cancellationToken);

        await AuditAdminAsync(
            auditWriter,
            "account_created",
            "Account",
            account.Id.ToString(),
            $"Admin created user: {credential.Username}",
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);

        _logger.LogInformation(
            "User created from Admin API: UserId={UserId}, Username={Username}",
            account.Id,
            LogValueSanitizer.Sanitize(credential.Username));

        return Ok(new AdminCreateUserResponse(
            account.Id.ToString(),
            credential.Username,
            request.DisplayName?.Trim() ?? credential.Username,
            account.IsActive,
            account.Remark ?? string.Empty,
            account.Nickname,
            account.CreatedAt.ToUnixTimeSeconds()));
    }

    [HttpPost("users/{userId:guid}/reset-password")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> ResetUserPassword(
        Guid userId,
        [FromBody] AdminResetPasswordRequest request,
        [FromServices] IPasswordHasher passwordHasher,
        [FromServices] IAccountRepository accountRepository,
        [FromServices] IPasswordCredentialRepository passwordCredentialRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        [FromServices] IdentityDbContext dbContext,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(request.NewPassword))
            return BadRequest(new ErrorResponse("New password cannot be empty."));

        // Administrators choose reset passwords without the creation/self-service password policy.
        return await dbContext.ExecuteTransactionalAsync(async (transaction, operationToken) =>
        {
            if (await accountRepository.GetByIdAsync(userId, operationToken) == null)
                return (IActionResult)NotFound(new ErrorResponse("User not found."));
            var credentials = await passwordCredentialRepository.GetUpToTwoByAccountIdAsync(userId, operationToken);
            if (credentials.Count == 0)
                return BadRequest(new ErrorResponse("User has no local password credential."));
            if (credentials.Count != 1)
                return Conflict(new ErrorResponse("User has multiple local password credentials."));

            var affected = await passwordCredentialRepository.UpdatePasswordHashAsync(
                credentials[0].Id, passwordHasher.HashPassword(request.NewPassword), operationToken);
            if (affected != 1)
                throw new DbUpdateConcurrencyException("Password credential changed during reset.");
            await AuditAdminAsync(
                auditWriter,
                "admin_password_reset",
                "Account",
                userId.ToString(),
                "Admin reset local password",
                operationToken,
                correlationId: HttpContext.GetCorrelationId());
            await unitOfWork.SaveChangesAsync(operationToken);
            await transaction.CommitAsync(operationToken);
            return Ok(new OperationResponse(true, "Password reset."));
        }, cancellationToken);
    }

    [HttpPost("users/phone")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> CreatePhoneUser(
        [FromBody] AdminCreatePhoneUserRequest request,
        [FromServices] IAccountRepository accountRepository,
        [FromServices] IUserLoginRepository userLoginRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(request.Phone))
            return BadRequest(new ErrorResponse("Phone number is required."));

        if (!MainlandChinaPhoneNumber.TryNormalize(request.Phone, out var phone))
            return BadRequest(new ErrorResponse("A valid mainland China mobile number is required."));
        var existingLogin = await userLoginRepository.GetBySmsPhoneAsync(phone, cancellationToken);
        if (existingLogin != null)
            return BadRequest(new ErrorResponse("Phone number already registered."));

        var account = new AccountEntity
        {
            Id = Guid.NewGuid(),
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            Remark = request.Remark?.Trim(),
            Nickname = request.Nickname?.Trim()
        };
        await accountRepository.AddAsync(account, cancellationToken);

        var userLogin = new UserLoginEntity
        {
            Id = Guid.NewGuid(),
            AccountId = account.Id,
            ProviderName = IdentityConstants.AuthMethodSms,
            ProviderUserId = phone
        };
        await userLoginRepository.AddAsync(userLogin, cancellationToken);

        await AuditAdminAsync(
            auditWriter,
            "account_created",
            "Account",
            account.Id.ToString(),
            "Admin created phone user",
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);

        _logger.LogInformation(
            "Phone user created from Admin API: AccountId={AccountId}, Phone={Phone}",
            account.Id,
            SensitiveDataMasker.MaskPhone(phone));

        return Ok(new AdminCreateUserResponse(
            account.Id.ToString(),
            phone,
            request.DisplayName?.Trim() ?? phone,
            account.IsActive,
            account.Remark ?? string.Empty,
            account.Nickname,
            account.CreatedAt.ToUnixTimeSeconds()));
    }

    [HttpPatch("users/{userId:guid}/remark")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> UpdateUserRemark(
        Guid userId,
        [FromBody] AdminUpdateRemarkRequest request,
        [FromServices] IAccountRepository accountRepository,
        [FromServices] IUnitOfWork unitOfWork,
        CancellationToken cancellationToken = default)
    {
        var account = await accountRepository.GetByIdAsync(userId, cancellationToken);
        if (account == null)
        {
            return NotFound(new ErrorResponse("User not found."));
        }

        account.Remark = request.Remark?.Trim();
        await accountRepository.UpdateAsync(account, cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);

        return Ok(new OperationResponse(true, "Remark updated."));
    }

    [HttpPatch("users/{userId:guid}/nickname")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> UpdateUserNickname(
        Guid userId,
        [FromBody] AdminUpdateNicknameRequest request,
        [FromServices] IAccountRepository accountRepository,
        [FromServices] IUnitOfWork unitOfWork,
        CancellationToken cancellationToken = default)
    {
        var account = await accountRepository.GetByIdAsync(userId, cancellationToken);
        if (account == null)
        {
            return NotFound(new ErrorResponse("User not found."));
        }

        account.Nickname = string.IsNullOrWhiteSpace(request.Nickname) ? null : request.Nickname.Trim();
        await accountRepository.UpdateAsync(account, cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);

        return Ok(new OperationResponse(true, "Nickname updated."));
    }

    /// <summary>
    /// PATCH /api/admin/users/{userId}/status — the <c>EV-08</c> account-state transaction.
    /// <para>
    /// Disabling an account (the <c>true → false</c> transition) revokes every still-unrevoked
    /// identity session of the account with reason <c>account_disabled</c> and every interactive
    /// refresh family of the account — session rows first, so the writes serialize against a
    /// concurrent code redemption or refresh rotation of the same account through the canonical
    /// session-row lock. The revocations, the state change, and the audit row (whose <c>after</c>
    /// payload carries the two bounded revocation counts) share one commit boundary; a repeat
    /// disable of an already-disabled account performs no writes at all.
    /// </para>
    /// </summary>
    [HttpPatch("users/{userId:guid}/status")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> UpdateUserStatus(
        Guid userId,
        [FromBody] AdminUpdateStatusRequest request,
        [FromServices] IAccountRepository accountRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        [FromServices] IdentityDbContext dbContext,
        [FromServices] IIdentitySessionRepository identitySessionRepository,
        [FromServices] IRefreshTokenFamilyStore refreshTokenFamilyStore,
        CancellationToken cancellationToken = default)
    {
        var result = await dbContext.ExecuteTransactionalAsync(async (transaction, operationToken) =>
        {
            var account = await accountRepository.GetByIdAsync(userId, operationToken);
            if (account == null)
            {
                await transaction.RollbackAsync(operationToken);
                return (Found: false, Message: string.Empty);
            }

            var beforeStatus = account.IsActive;
            account.IsActive = request.IsActive;
            await accountRepository.UpdateAsync(account, operationToken);

            var revokedSessions = 0;
            var revokedFamilyMembers = 0;
            if (beforeStatus && !request.IsActive)
            {
                // EV-08: the disable transaction owns every promised explicit revocation. The
                // conditional updates keep each row's first revocation fact authoritative, and
                // the session writes run first so a concurrent redemption/rotation of the same
                // account serializes on the session-row lock of the canonical lock order.
                var now = DateTimeOffset.UtcNow;
                revokedSessions = await identitySessionRepository.MarkRevokedByAccountAsync(
                    account.Id, "account_disabled", now, operationToken);
                revokedFamilyMembers = await refreshTokenFamilyStore.RevokeByAccountAsync(
                    account.Id, RefreshFamilyRevocationReason.AccountDisabled, operationToken);
            }

            await AuditAdminAsync(
                auditWriter,
                request.IsActive ? "account_enabled" : "account_disabled",
                "Account",
                account.Id.ToString(),
                request.IsActive
                    ? $"Admin enabled user: {userId}"
                    : $"Admin disabled user: {userId}; revoked sessions: {revokedSessions}; " +
                      $"revoked family members: {revokedFamilyMembers}",
                operationToken);
            await unitOfWork.SaveChangesAsync(operationToken);
            await transaction.CommitAsync(operationToken);
            return (Found: true, Message: request.IsActive ? "User enabled." : "User disabled.");
        }, cancellationToken);

        if (!result.Found)
        {
            return NotFound(new ErrorResponse("User not found."));
        }

        return Ok(new OperationResponse(true, result.Message));
    }

    [HttpGet("apps")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> GetApps(
        [FromServices] IdentityDbContext dbContext,
        [FromServices] JwtOptions jwtOptions,
        CancellationToken cancellationToken = default)
    {
        var allApps = await dbContext.AppRegistrations
            .AsNoTracking()
            .Include(app => app.RedirectUris)
            .OrderByDescending(app => app.CreatedAt)
            .ToListAsync(cancellationToken);

        var items = allApps
            .Select(app => new AdminAppListItemResponse(
                app.AppId,
                app.AppName,
                app.CallbackUrl ?? string.Empty,
                app.CallbackExpiresAt.HasValue ? app.CallbackExpiresAt.Value.ToUnixTimeSeconds() : null,
                app.IsActive,
                app.CreatedAt.ToUnixTimeSeconds(),
                app.LdapLoginMode.ToString(),
                app.SmsLoginMode.ToString(),
                app.SmsProfileKey,
                app.WechatLoginMode.ToString(),
                app.AudienceMode.ToString(),
                // Compute the effective aud value for the admin console so the frontend does not
                // duplicate the resolution rules.
                JwtTokenService.ResolveAudience(app, jwtOptions),
                app.ClientType.ToString(),
                app.AllowAuthorizationCode,
                SplitCanonicalScopes(app.AllowedScopes),
                app.AllowRefreshToken,
                app.IdentitySessionMaxAgeSeconds,
                RegisteredUris(app, RedirectUriKind.Redirect),
                RegisteredUris(app, RedirectUriKind.PostLogout)))
            .ToList();

        return Ok((IReadOnlyList<AdminAppListItemResponse>)items);
    }

    [HttpPost("apps")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> CreateApp(
        [FromBody] AdminCreateAppRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] CallbackUrlValidator callbackUrlValidator,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(request.AppName))
        {
            return BadRequest(new ErrorResponse("App name cannot be empty."));
        }

        var callbackUrl = string.IsNullOrWhiteSpace(request.CallbackUrl)
            ? null
            : request.CallbackUrl.Trim();
        if (callbackUrl != null)
        {
            var validation = await callbackUrlValidator.ValidateAsync(
                callbackUrl,
                cancellationToken);
            if (!validation.IsValid)
            {
                return BadRequest(new ErrorResponse(
                    $"Invalid callback URL: {validation.ErrorMessage}"));
            }
        }

        // The closed-set client type: omitted means the historical Confidential registration with
        // a generated secret; Public never generates, stores, or returns a secret (DF-02).
        OidcClientType clientType;
        try
        {
            clientType = OidcClientConfigurationApplier.ResolveClientType(
                request.ClientType, OidcClientType.Confidential);
        }
        catch (OidcClientConfigurationException exception)
        {
            return BadRequest(new ErrorResponse(exception.Message));
        }

        var isPublicClient = clientType == OidcClientType.Public;
        var newAppId = Guid.NewGuid().ToString("N");
        var newAppSecret = isPublicClient
            ? null
            : NewAppSecret();

        var app = new AppRegistrationEntity
        {
            Id = Guid.NewGuid(),
            AppId = newAppId,
            ClientType = clientType,
            // The Public ⇔ empty-hash invariant: a Public registration carries no hash at all,
            // and every secret verification point fails closed on the empty value.
            AppSecretHash = isPublicClient
                ? string.Empty
                : BCrypt.Net.BCrypt.HashPassword(newAppSecret!),
            AppName = request.AppName.Trim(),
            CallbackUrl = callbackUrl,
            CallbackExpiresAt = callbackUrl == null
                ? null
                : (request.TtlSeconds == IdentityConstants.CallbackTtlNeverExpire
                    ? null
                    : DateTimeOffset.UtcNow.AddSeconds(request.TtlSeconds > 0 ? request.TtlSeconds : IdentityConstants.DefaultCallbackTtlSeconds)),
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow
        };

        await appRegistrationRepository.AddAsync(app, cancellationToken);

        // The generated secret and its hash stay out of the record; the shared model keeps only
        // the closed description naming the application.
        await AuditAdminAsync(
            auditWriter,
            "app_created",
            "AppRegistration",
            app.AppId,
            $"Admin created app: {app.AppName}",
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);

        return Ok(new AdminCreateAppResponse(
            app.AppId,
            newAppSecret,
            app.AppName,
            app.CallbackUrl ?? string.Empty,
            app.CallbackExpiresAt.HasValue ? app.CallbackExpiresAt.Value.ToUnixTimeSeconds() : null));
    }

    /// <summary>
    /// PUT /api/admin/apps/{appId}/callback — the callback configuration transaction, which also
    /// owns the <c>EV-09</c> application-deactivation revocation.
    /// <para>
    /// Deactivating an application (the <c>IsActive</c> <c>true → false</c> transition) revokes
    /// every still-unrevoked interactive refresh family of that application in the same unit;
    /// the identity sessions stay untouched because a session is shared across applications. The
    /// audit row's <c>after</c> payload carries the bounded family-revocation count. URI
    /// validation (which may resolve DNS) runs before the transaction opens.
    /// </para>
    /// </summary>
    [HttpPut("apps/{appId}/callback")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> UpdateCallback(
        string appId,
        [FromBody] AdminUpdateCallbackRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] CallbackUrlValidator callbackUrlValidator,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        [FromServices] IdentityDbContext dbContext,
        [FromServices] IRefreshTokenFamilyStore refreshTokenFamilyStore,
        CancellationToken cancellationToken = default,
        [FromServices] AppSecretVerificationCache? secretCache = null)
    {
        // Validated before the transaction opens: the check depends only on the submitted URL,
        // and holding a database transaction across its DNS resolution would be wrong.
        string? validatedCallbackUrl = null;
        if (!string.IsNullOrWhiteSpace(request.CallbackUrl))
        {
            validatedCallbackUrl = request.CallbackUrl.Trim();
            var validation = await callbackUrlValidator.ValidateAsync(
                validatedCallbackUrl,
                cancellationToken);
            if (!validation.IsValid)
            {
                return BadRequest(new ErrorResponse(
                    $"Invalid callback URL: {validation.ErrorMessage}"));
            }
        }

        string? canonicalAppId = null;
        var result = await dbContext.ExecuteTransactionalAsync(async (transaction, operationToken) =>
        {
            // EV-09 needs the row lock before the family revocation below: a code issuance, a
            // family-writing code redemption, or a refresh rotation that decides on this
            // application waits for this transaction, and one that committed first is visible to
            // the revocation statement.
            await appRegistrationRepository.LockByAppIdAsync(appId, operationToken);
            var app = await appRegistrationRepository.GetByAppIdAsync(appId, operationToken);
            if (app == null)
            {
                await transaction.RollbackAsync(operationToken);
                return false;
            }

            canonicalAppId = app.AppId;

            if (validatedCallbackUrl is null)
            {
                app.CallbackUrl = null;
                app.CallbackExpiresAt = null;
            }
            else
            {
                app.CallbackUrl = validatedCallbackUrl;
                app.CallbackExpiresAt = request.TtlSeconds == IdentityConstants.CallbackTtlNeverExpire
                    ? null
                    : DateTimeOffset.UtcNow.AddSeconds(request.TtlSeconds > 0 ? request.TtlSeconds : IdentityConstants.DefaultCallbackTtlSeconds);
            }

            var deactivating = app.IsActive && !request.IsActive;
            app.IsActive = request.IsActive;

            var revokedFamilyMembers = 0;
            if (deactivating)
            {
                // EV-09: the deactivation transaction owns the promised family disposal. Sessions
                // stay: a session of the same account on another application remains usable.
                revokedFamilyMembers = await refreshTokenFamilyStore.RevokeByApplicationAsync(
                    app.AppId, RefreshFamilyRevocationReason.ApplicationDisabled, operationToken);
            }

            await AuditAdminAsync(
                auditWriter,
                "app_callback_updated",
                "AppRegistration",
                app.AppId,
                $"Admin updated callback configuration for app: {app.AppName}; " +
                $"active={request.IsActive}; revoked family members: {revokedFamilyMembers}",
                operationToken);
            await unitOfWork.SaveChangesAsync(operationToken);
            await transaction.CommitAsync(operationToken);
            return true;
        }, cancellationToken);

        if (!result)
        {
            return NotFound(new ErrorResponse("App not found."));
        }

        secretCache?.Invalidate(canonicalAppId ?? appId);
        return Ok(new OperationResponse(true, "Callback configuration updated."));
    }

    [HttpDelete("apps/{appId}")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> DeleteApp(
        string appId,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken = default,
        [FromServices] AppSecretVerificationCache? secretCache = null)
    {
        var app = await appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null)
        {
            return NotFound(new ErrorResponse("App not found."));
        }

        await appRegistrationRepository.DeleteAsync(app, cancellationToken);

        await AuditAdminAsync(
            auditWriter,
            "app_deleted",
            "AppRegistration",
            appId,
            $"Admin deleted app: {app.AppName}",
            cancellationToken);

        try
        {
            await unitOfWork.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException exception)
            when (DatabaseConstraintViolation.IsForeignKeyViolation(exception))
        {
            // EV-34: the database's restrictive reference (PS-23) is the only authority — a
            // retained interactive artifact still references this application, so nothing was
            // deleted and no audit row survives. Deactivation (EV-09) is the immediate stop;
            // once retention cleanup removes the last reference, the unchanged delete succeeds.
            // The message names no record id, handle, constraint, or table.
            return Conflict(new ErrorResponse(
                "App is still referenced by retained interactive authorization records. " +
                "Deactivate it and retry after retention cleanup removes them."));
        }

        secretCache?.Invalidate(app.AppId);
        return Ok(new OperationResponse(true, "App deleted."));
    }

    [HttpGet("sms/profiles")]
    [Authorize(Policy = "AdminSession")]
    public IActionResult GetSmsProfiles([FromServices] SmsOptions options) =>
        Ok(options.Profiles.OrderBy(item => item.Key).Select(item => new
        {
            Key = item.Key,
            item.Value.Provider
        }));

    [HttpPut("apps/{appId}/sms-policy")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> UpdateSmsPolicy(
        string appId,
        [FromBody] AdminUpdateSmsPolicyRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] SmsOptions options,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        var app = await appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));
        if (!Enum.TryParse<SmsLoginMode>(request.Mode, true, out var mode) || !Enum.IsDefined(mode))
            return BadRequest(new ErrorResponse("Invalid SMS login mode."));

        // A provider profile is only needed to *send* codes. A deployment may enable SMS login without
        // one and admit the phones on the bypass allow-list, so only an unknown key is rejected here;
        // POST /api/auth/sms-code reports the missing provider when a code is actually requested.
        var profileKey = string.IsNullOrWhiteSpace(request.ProfileKey) ? null : request.ProfileKey.Trim();
        if (profileKey != null && !options.Profiles.ContainsKey(profileKey))
            return BadRequest(new ErrorResponse("Unknown SMS provider profile."));

        var beforeMode = app.SmsLoginMode;
        app.SmsLoginMode = mode;
        app.SmsProfileKey = profileKey;

        await AuditAdminAsync(
            auditWriter,
            "app_sms_policy_updated",
            "AppRegistration",
            appId,
            $"SMS login mode changed from {beforeMode} to {mode}; profile={profileKey ?? "none"}",
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);
        return Ok(new OperationResponse(true, "SMS login policy updated."));
    }

    [HttpGet("apps/{appId}/sms-users")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> GetSmsUsers(
        string appId,
        [FromServices] IdentityDbContext dbContext,
        CancellationToken cancellationToken)
    {
        var app = await dbContext.AppRegistrations.AsNoTracking().FirstOrDefaultAsync(
            item => item.AppIdNormalized == IdentityValueNormalizer.Normalize(appId), cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));

        var provider = IdentityValueNormalizer.Normalize(IdentityConstants.AuthMethodSms);
        var users = await dbContext.AppSmsAccesses.AsNoTracking()
            .Where(access => access.AppRegistrationId == app.Id)
            .Join(dbContext.UserLogins.AsNoTracking().Where(login => login.ProviderNameNormalized == provider),
                access => access.UserLoginId, login => login.Id, (access, login) => new { access, login })
            .OrderByDescending(item => item.access.CreatedAt)
            .Select(item => new AdminSmsUserResponse(
                item.login.Id.ToString(), item.login.AccountId.ToString(), item.login.ProviderUserId,
                item.access.ApprovalSource.ToString(), item.access.IsActive,
                item.access.CreatedAt.ToUnixTimeSeconds()))
            .ToListAsync(cancellationToken);
        return Ok((IReadOnlyList<AdminSmsUserResponse>)users);
    }

    [HttpPost("apps/{appId}/sms-users")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> AddSmsUser(
        string appId,
        [FromBody] AdminAddSmsUserRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] ISmsAdmissionService admissionService,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        if (!MainlandChinaPhoneNumber.TryNormalize(request.Phone, out var phone))
            return BadRequest(new ErrorResponse("A valid mainland China mobile number is required."));
        var app = await appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));

        var actorId = GetAdminIdentity().ActorId;
        var admission = await admissionService.ProvisionAsync(
            app,
            phone,
            SmsAccessApprovalSource.Admin,
            actorId,
            cancellationToken,
            async result => await AuditAdminAsync(
                auditWriter,
                "app_sms_user_approved",
                "AppRegistration",
                appId,
                "Administrator approved an SMS identity for the application",
                cancellationToken));
        return Ok(new AdminSmsUserResponse(
            admission.Login.Id.ToString(), admission.Account.Id.ToString(), admission.Login.ProviderUserId,
            admission.Access.ApprovalSource.ToString(), admission.Access.IsActive,
            admission.Access.CreatedAt.ToUnixTimeSeconds()));
    }

    [HttpDelete("apps/{appId}/sms-users/{loginId:guid}")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> RevokeSmsUser(
        string appId,
        Guid loginId,
        [FromServices] IdentityDbContext dbContext,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        var app = await dbContext.AppRegistrations.FirstOrDefaultAsync(
            item => item.AppIdNormalized == IdentityValueNormalizer.Normalize(appId), cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));
        var access = await dbContext.AppSmsAccesses.FirstOrDefaultAsync(
            item => item.AppRegistrationId == app.Id && item.UserLoginId == loginId, cancellationToken);
        if (access == null) return NotFound(new ErrorResponse("SMS application access not found."));

        var revoked = await RevokeAppAccessAsync<AppSmsAccessEntity>(
            dbContext,
            access.Id,
            item => item.IsActive = false,
            token => token.AppId == app.AppId && token.SmsUserLoginId == loginId && !token.IsRevoked,
            async operationCancellationToken => await AuditAdminAsync(
                auditWriter,
                "app_sms_user_revoked",
                "AppRegistration",
                appId,
                "Administrator revoked an SMS identity for the application",
                operationCancellationToken),
            cancellationToken);
        if (!revoked) return NotFound(new ErrorResponse("SMS application access not found."));
        return Ok(new OperationResponse(true, "SMS application access revoked."));
    }

    [HttpPut("apps/{appId}/wechat-policy")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> UpdateWechatPolicy(
        string appId,
        [FromBody] AdminUpdateWechatPolicyRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] WechatOptions wechatOptions,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        var app = await appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));
        if (!Enum.TryParse<WechatLoginMode>(request.Mode, true, out var mode) || !Enum.IsDefined(mode))
            return BadRequest(new ErrorResponse("Invalid WeChat login mode."));
        if (mode != WechatLoginMode.Disabled && !wechatOptions.IsConfigured)
            return BadRequest(new ErrorResponse("WeChat credentials are not configured for this deployment."));

        var beforeMode = app.WechatLoginMode;
        app.WechatLoginMode = mode;

        await AuditAdminAsync(
            auditWriter,
            "app_wechat_policy_updated",
            "AppRegistration",
            appId,
            $"WeChat login mode changed from {beforeMode} to {mode}",
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);
        return Ok(new OperationResponse(true, "WeChat login policy updated."));
    }

    /// <summary>
    /// PUT /api/admin/apps/{appId}/audience-mode — changes the <c>aud</c> of access tokens issued
    /// for this application. Before switching to <c>PerApplication</c>, downstream services must
    /// already accept both the shared audience and this application's <c>AppId</c>; otherwise,
    /// tokens already in use will fail downstream validation. See
    /// docs/overview/StandardsConformance.md.
    /// </summary>
    [HttpPut("apps/{appId}/audience-mode")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> UpdateAudienceMode(
        string appId,
        [FromBody] AdminUpdateAudienceModeRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] JwtOptions jwtOptions,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        var app = await appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));
        if (!Enum.TryParse<AudienceMode>(request.Mode, true, out var mode) || !Enum.IsDefined(mode))
            return BadRequest(new ErrorResponse("Invalid audience mode."));

        var beforeMode = app.AudienceMode;
        app.AudienceMode = mode;
        var audience = JwtTokenService.ResolveAudience(app, jwtOptions);

        await AuditAdminAsync(
            auditWriter,
            "app_audience_mode_updated",
            "AppRegistration",
            appId,
            $"Access-token audience mode changed from {beforeMode} to {mode}; aud={audience}",
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);
        return Ok(new OperationResponse(true, $"Access tokens for this application now carry aud={audience}."));
    }

    /// <summary>
    /// GET /api/admin/apps/{appId}/oidc — the interactive OIDC configuration of one application.
    /// <para>
    /// The two URI sets are separate registrations and are returned separately. Neither is the
    /// claims callback, which stays on its own endpoint and is never mixed in here.
    /// </para>
    /// </summary>
    [HttpGet("apps/{appId}/oidc")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> GetOidcConfiguration(
        string appId,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        CancellationToken cancellationToken)
    {
        var app = await appRegistrationRepository.GetByAppIdWithOidcConfigurationAsync(
            appId,
            cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));

        return Ok(Describe(app));
    }

    /// <summary>
    /// Replaces one Public application's trusted SPA Origins. Registration alone grants no CORS
    /// permission; the browser response policy is enabled by a later change.
    /// </summary>
    [HttpPut("apps/{appId}/oidc/allowed-origins")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> ReplaceOidcAllowedOrigins(
        string appId,
        [FromBody] AdminReplaceAllowedOriginsRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        [FromServices] IWebHostEnvironment environment,
        [FromServices] IdentityDbContext dbContext,
        CancellationToken cancellationToken)
    {
        if (request.Origins is null)
        {
            return BadRequest(new ErrorResponse("An origins array is required."));
        }

        IReadOnlyList<string> origins;
        try
        {
            origins = OidcAllowedOriginValidator.ValidateAndCanonicalize(
                request.Origins, environment.IsDevelopment());
        }
        catch (OidcClientConfigurationException exception)
        {
            return BadRequest(new ErrorResponse(exception.Message));
        }

        var result = await dbContext.ExecuteTransactionalAsync<IActionResult?>(async (transaction, operationToken) =>
        {
            var app = await appRegistrationRepository.GetByAppIdWithOidcConfigurationAsync(
                appId, operationToken);
            if (app is null)
            {
                await transaction.RollbackAsync(operationToken);
                return null;
            }

            if (app.ClientType != OidcClientType.Public)
            {
                await transaction.RollbackAsync(operationToken);
                return BadRequest(new ErrorResponse("Allowed Origins require a Public application."));
            }

            await appRegistrationRepository.ReplaceAllowedOriginsAsync(
                app,
                origins.Select(origin => new AppAllowedOriginEntity
                {
                    Id = Guid.NewGuid(),
                    AppRegistrationId = app.Id,
                    CanonicalOrigin = origin
                }),
                operationToken);
            await AuditAdminAsync(
                auditWriter,
                "app_oidc_allowed_origins_replaced",
                "AppRegistration",
                app.AppId,
                $"Public Origin registrations replaced; count: {origins.Count}",
                operationToken);
            await unitOfWork.SaveChangesAsync(operationToken);
            await transaction.CommitAsync(operationToken);
            return Ok(Describe(app));
        }, cancellationToken);

        return result ?? NotFound(new ErrorResponse("App not found."));
    }

    /// <summary>
    /// PUT /api/admin/apps/{appId}/oidc-policy — replaces the interactive policy fields.
    /// <para>
    /// The whole resulting configuration, including the URI registrations the request does not
    /// mention, is revalidated together. That is what makes a request such as "enable the code flow"
    /// fail when the application has no redirect URI, instead of committing a policy the
    /// authorization endpoint could never honour.
    /// </para>
    /// <para>
    /// Turning the refresh capability off (the <c>allow_refresh_token</c> <c>true → false</c>
    /// transition) also revokes every still-unrevoked interactive refresh family of the
    /// application inside the same transaction (<c>EV-11</c>); the audit row's <c>after</c>
    /// payload carries the bounded revocation count.
    /// </para>
    /// </summary>
    [HttpPut("apps/{appId}/oidc-policy")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> UpdateOidcPolicy(
        string appId,
        [FromBody] AdminUpdateOidcPolicyRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        [FromServices] IdentityDbContext dbContext,
        [FromServices] IRefreshTokenFamilyStore refreshTokenFamilyStore,
        CancellationToken cancellationToken,
        [FromServices] AppSecretVerificationCache? secretCache = null)
    {
        var result = await dbContext.ExecuteTransactionalAsync<IActionResult?>(async (transaction, operationToken) =>
        {
            // EV-11 needs the row lock before the family revocation below, with the same
            // application-then-redirect order as code issuance: a family-writing code redemption
            // or a refresh rotation that decides on this policy waits for this transaction, and
            // one that committed first is visible to the revocation statement.
            await appRegistrationRepository.LockByAppIdAsync(appId, operationToken);
            var app = await appRegistrationRepository.GetByAppIdWithOidcConfigurationAsync(
                appId, operationToken);
            if (app == null)
            {
                await transaction.RollbackAsync(operationToken);
                return null;
            }

            var beforeAllowRefreshToken = app.AllowRefreshToken;
            var beforeClientType = app.ClientType;
            OidcClientConfigurationChange change;
            try
            {
                change = OidcClientConfigurationApplier.Apply(
                    app,
                    new OidcClientConfigurationInput
                    {
                        ClientType = request.ClientType,
                        AllowAuthorizationCode = request.AllowAuthorizationCode,
                        AllowedScopes = request.AllowedScopes,
                        AllowRefreshToken = request.AllowRefreshToken,
                        IdentitySessionMaxAgeSeconds = request.IdentitySessionMaxAgeSeconds,
                        RedirectUris = RegisteredUris(app, RedirectUriKind.Redirect),
                        PostLogoutRedirectUris = RegisteredUris(app, RedirectUriKind.PostLogout)
                    });
            }
            catch (OidcClientConfigurationException exception)
            {
                // A rejected configuration leaves the tracked graph untouched; the rollback
                // drops the re-read entity so nothing of this attempt survives. This is also the
                // Confidential → Public downgrade rejection: the validator refuses it, the row is
                // unchanged, and the transaction rolls back.
                await transaction.RollbackAsync(operationToken);
                return BadRequest(new ErrorResponse(exception.Message));
            }

            // The upgrade direction is explicit and must not leave an empty hash behind: a
            // Public → Confidential conversion mints a fresh secret through the existing
            // generation path inside the same transaction and returns it once. The downgrade
            // direction never reaches here (the validator rejects it above).
            string? issuedAppSecret = null;
            if (beforeClientType == OidcClientType.Public
                && app.ClientType == OidcClientType.Confidential)
            {
                issuedAppSecret = NewAppSecret();
                app.AppSecretHash = BCrypt.Net.BCrypt.HashPassword(issuedAppSecret);
            }

            await appRegistrationRepository.AddRedirectUrisAsync(change.AddedRegistrations, operationToken);
            await appRegistrationRepository.RemoveRedirectUrisAsync(change.RemovedRegistrations, operationToken);

            var revokedFamilyMembers = 0;
            if (beforeAllowRefreshToken && !app.AllowRefreshToken)
            {
                // EV-11: the capability-off transaction owns the promised family disposal.
                revokedFamilyMembers = await refreshTokenFamilyStore.RevokeByApplicationAsync(
                    app.AppId, RefreshFamilyRevocationReason.RefreshCapabilityDisabled, operationToken);
            }

            await AuditAdminAsync(
                auditWriter,
                "app_oidc_policy_updated",
                "AppRegistration",
                app.AppId,
                $"Interactive OIDC policy updated; client={app.ClientType}; " +
                $"revoked family members: {revokedFamilyMembers}",
                operationToken);
            await unitOfWork.SaveChangesAsync(operationToken);
            await transaction.CommitAsync(operationToken);
            secretCache?.Invalidate(app.AppId);
            return Ok(Describe(app, issuedAppSecret));
        }, cancellationToken);

        return result ?? NotFound(new ErrorResponse("App not found."));
    }

    /// <summary>
    /// POST /api/admin/apps/{appId}/oidc/redirect-uris — registers one or more URIs of one kind.
    /// <para>
    /// The request is one unit: if any submitted value fails registration policy, or the resulting
    /// set would break a cross-field rule, nothing is registered.
    /// </para>
    /// </summary>
    [HttpPost("apps/{appId}/oidc/redirect-uris")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> AddOidcRedirectUris(
        string appId,
        [FromBody] AdminAddRedirectUrisRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        var app = await appRegistrationRepository.GetByAppIdWithOidcConfigurationAsync(
            appId,
            cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));
        if (!Enum.TryParse<RedirectUriKind>(request.Kind, true, out var kind) || !Enum.IsDefined(kind))
            return BadRequest(new ErrorResponse("Invalid redirect URI kind."));
        if (request.Uris == null || request.Uris.Count == 0)
            return BadRequest(new ErrorResponse("At least one redirect URI is required."));

        var redirect = RegisteredUris(app, RedirectUriKind.Redirect).ToList();
        var postLogout = RegisteredUris(app, RedirectUriKind.PostLogout).ToList();
        (kind == RedirectUriKind.Redirect ? redirect : postLogout).AddRange(request.Uris);

        return await ApplyOidcConfigurationAsync(
            app,
            CurrentPolicyWith(app, redirect, postLogout),
            "app_oidc_redirect_uris_added",
            "Redirect URI registrations updated.",
            appRegistrationRepository,
            unitOfWork,
            auditWriter,
            cancellationToken);
    }

    /// <summary>
    /// DELETE /api/admin/apps/{appId}/oidc/redirect-uris/{registrationId} — removes one registration.
    /// <para>
    /// Removing the last redirect URI of an application that still has the code flow enabled is
    /// rejected: an interactive client with no destination is not a configuration the authorization
    /// endpoint can act on.
    /// </para>
    /// </summary>
    [HttpDelete("apps/{appId}/oidc/redirect-uris/{registrationId:guid}")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> RemoveOidcRedirectUri(
        string appId,
        Guid registrationId,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        var app = await appRegistrationRepository.GetByAppIdWithOidcConfigurationAsync(
            appId,
            cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));

        var registration = app.RedirectUris.FirstOrDefault(uri => uri.Id == registrationId);
        if (registration == null) return NotFound(new ErrorResponse("Redirect URI registration not found."));

        var redirect = RegisteredUris(app, RedirectUriKind.Redirect).ToList();
        var postLogout = RegisteredUris(app, RedirectUriKind.PostLogout).ToList();
        (registration.Kind == RedirectUriKind.Redirect ? redirect : postLogout)
            .Remove(registration.CanonicalUri);

        return await ApplyOidcConfigurationAsync(
            app,
            CurrentPolicyWith(app, redirect, postLogout),
            "app_oidc_redirect_uris_removed",
            "Redirect URI registrations updated.",
            appRegistrationRepository,
            unitOfWork,
            auditWriter,
            cancellationToken);
    }

    /// <summary>
    /// Validates and commits one interactive configuration change with its audit row.
    /// <para>
    /// Validation runs before anything is staged, so a rejected request leaves the row exactly as it
    /// was and one <c>SaveChanges</c> makes an accepted one and its audit row effective as a unit.
    /// </para>
    /// </summary>
    private async Task<IActionResult> ApplyOidcConfigurationAsync(
        AppRegistrationEntity app,
        OidcClientConfigurationInput input,
        string auditAction,
        string successMessage,
        IAppRegistrationRepository appRegistrationRepository,
        IUnitOfWork unitOfWork,
        IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        OidcClientConfigurationChange change;
        try
        {
            change = OidcClientConfigurationApplier.Apply(app, input);
        }
        catch (OidcClientConfigurationException exception)
        {
            return BadRequest(new ErrorResponse(exception.Message));
        }

        await appRegistrationRepository.AddRedirectUrisAsync(change.AddedRegistrations, cancellationToken);
        await appRegistrationRepository.RemoveRedirectUrisAsync(change.RemovedRegistrations, cancellationToken);

        await AuditAdminAsync(
            auditWriter,
            auditAction,
            "AppRegistration",
            app.AppId,
            successMessage,
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);

        return Ok(Describe(app));
    }

    /// <summary>The current policy fields with a different pair of URI sets.</summary>
    private static OidcClientConfigurationInput CurrentPolicyWith(
        AppRegistrationEntity app,
        IReadOnlyList<string> redirectUris,
        IReadOnlyList<string> postLogoutRedirectUris) => new()
        {
            ClientType = app.ClientType.ToString(),
            AllowAuthorizationCode = app.AllowAuthorizationCode,
            AllowedScopes = SplitCanonicalScopes(app.AllowedScopes),
            AllowRefreshToken = app.AllowRefreshToken,
            IdentitySessionMaxAgeSeconds = app.IdentitySessionMaxAgeSeconds,
            RedirectUris = redirectUris,
            PostLogoutRedirectUris = postLogoutRedirectUris
        };

    private static AdminAppOidcResponse Describe(
        AppRegistrationEntity app,
        string? issuedAppSecret = null) => new(
        app.AppId,
        app.ClientType.ToString(),
        app.AllowAuthorizationCode,
        SplitCanonicalScopes(app.AllowedScopes),
        app.AllowRefreshToken,
        app.IdentitySessionMaxAgeSeconds,
        app.AudienceMode.ToString(),
        Registrations(app, RedirectUriKind.Redirect),
        Registrations(app, RedirectUriKind.PostLogout),
        app.AllowedOrigins.Select(item => item.CanonicalOrigin)
            .OrderBy(origin => origin, StringComparer.Ordinal).ToList(),
        issuedAppSecret);

    private static IReadOnlyList<AdminAppRedirectUriResponse> Registrations(
        AppRegistrationEntity app,
        RedirectUriKind kind) =>
        app.RedirectUris
            .Where(uri => uri.Kind == kind)
            .OrderBy(uri => uri.CanonicalUri, StringComparer.Ordinal)
            .Select(uri => new AdminAppRedirectUriResponse(uri.Id, uri.Kind.ToString(), uri.CanonicalUri))
            .ToList();

    private static IReadOnlyList<string> RegisteredUris(AppRegistrationEntity app, RedirectUriKind kind) =>
        app.RedirectUris
            .Where(uri => uri.Kind == kind)
            .Select(uri => uri.CanonicalUri)
            .OrderBy(uri => uri, StringComparer.Ordinal)
            .ToList();

    private static IReadOnlyList<string> SplitCanonicalScopes(string canonicalScopes) =>
        canonicalScopes.Split(' ', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>
    /// GET /api/admin/apps/{appId}/exchange-trusts — lists the source applications whose refresh
    /// tokens this application accepts. Trust edges are directed: this endpoint lists sources;
    /// the reverse direction is not implied. See
    /// docs/adr/0003-cross-application-refresh-grant.md.
    /// </summary>
    [HttpGet("apps/{appId}/exchange-trusts")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> GetExchangeTrusts(
        string appId,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] IAppExchangeTrustRepository exchangeTrustRepository,
        CancellationToken cancellationToken)
    {
        var app = await appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));

        var trusts = await exchangeTrustRepository.ListSourcesAsync(app.Id, cancellationToken);
        var items = trusts
            .Select(trust => new AdminExchangeTrustResponse(
                trust.SourceAppId, trust.SourceAppName, trust.SourceIsActive,
                trust.CreatedAt.ToUnixTimeSeconds()))
            .ToList();
        return Ok((IReadOnlyList<AdminExchangeTrustResponse>)items);
    }

    /// <summary>
    /// POST /api/admin/apps/{appId}/exchange-trusts — allows this application to accept refresh
    /// tokens issued by a source application. Adding this edge means anyone holding a refresh token
    /// from the source application can exchange it for a session in this application for the same
    /// account. If this application is more privileged than the source, its callback and
    /// authorization rules must enforce the difference rather than assuming this edge does not
    /// exist.
    /// </summary>
    [HttpPost("apps/{appId}/exchange-trusts")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> AddExchangeTrust(
        string appId,
        [FromBody] AdminAddExchangeTrustRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] IAppExchangeTrustRepository exchangeTrustRepository,
        [FromServices] IManagementAuditWriter auditWriter,
        [FromServices] IUnitOfWork unitOfWork,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.SourceAppId))
            return BadRequest(new ErrorResponse("A source AppId is required."));

        var app = await appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));

        var sourceApp = await appRegistrationRepository.GetByAppIdAsync(
            request.SourceAppId.Trim(), cancellationToken);
        if (sourceApp == null) return NotFound(new ErrorResponse("Source app not found."));
        if (sourceApp.Id == app.Id)
            return BadRequest(new ErrorResponse("An application cannot trust itself."));

        var actorId = GetAdminIdentity().ActorId;
        var trust = await exchangeTrustRepository.AddAsync(app, sourceApp, actorId, cancellationToken);
        await AuditAdminAsync(
            auditWriter,
            "app_exchange_trust_added",
            "AppRegistration",
            appId,
            $"Application now accepts refresh tokens issued to {sourceApp.AppId}",
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);
        return Ok(new AdminExchangeTrustResponse(
            trust.SourceAppId, trust.SourceAppName, trust.SourceIsActive,
            trust.CreatedAt.ToUnixTimeSeconds()));
    }

    public sealed record EmbeddedPolicyRequest(bool Enabled, bool Password, bool Sms, string Reason, Guid? Version);

    [HttpGet("apps/{appId}/embedded")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> ReadEmbedded(string appId, [FromServices] IdentityDbContext db, CancellationToken ct)
    {
        var policy = await db.EmbeddedApprovals.AsNoTracking().SingleOrDefaultAsync(
            x => db.AppRegistrations.Any(a => a.Id == x.AppId && a.AppId == appId), ct);
        return policy == null ? NotFound() : Ok(policy);
    }

    [HttpPut("apps/{appId}/embedded")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> ApproveEmbedded(
        string appId, [FromBody] EmbeddedPolicyRequest request,
        [FromServices] IdentityDbContext database,
        [FromServices] IManagementAuditWriter audit,
        CancellationToken ct)
    {
        var app = await database.AppRegistrations.SingleOrDefaultAsync(a => a.AppId == appId, ct);
        if (app == null) return NotFound();
        if (GetAdminIdentity().ActorId is not Guid actor) return Forbid();
        bool enabled = request.Enabled;
        if (string.IsNullOrWhiteSpace(request.Reason) || request.Reason.Length > 256
            || enabled && !request.Password && !request.Sms) return BadRequest();
        if (enabled && (!app.IsActive || app.ClientType != OidcClientType.Confidential
            || app.AudienceMode != AudienceMode.PerApplication || string.IsNullOrEmpty(app.AppSecretHash)))
            return BadRequest();
        var approval = await database.EmbeddedApprovals.FindAsync([app.Id], ct);
        if (approval?.Version != request.Version) return Conflict();
        if (enabled)
        {
            if (approval == null)
            {
                approval = new EmbeddedApproval { AppId = app.Id, Reason = request.Reason };
                database.EmbeddedApprovals.Add(approval);
            }
            approval.Version = Guid.NewGuid();
            approval.ApprovedAt = DateTimeOffset.UtcNow;
            approval.OperatorId = actor;
            approval.Reason = request.Reason;
            approval.Password = request.Password;
            approval.Sms = request.Sms;
        }
        else if (approval != null)
        {
            database.EmbeddedApprovals.Remove(approval);
            database.EmbeddedTrusts.RemoveRange(await database.EmbeddedTrusts
                .Where(x => x.TargetId == app.Id || x.SourceId == app.Id).ToListAsync(ct));
        }
        await AuditAdminAsync(audit, enabled ? "embedded_approved" : "embedded_disabled",
            "AppRegistration", app.AppId, "Embedded authorization policy changed", ct);
        await database.SaveChangesAsync(ct);
        return Ok(new { enabled });
    }

    [HttpPut("apps/{appId}/embedded-trusts/{sourceAppId}")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> SetEmbeddedTrust(
        string appId, string sourceAppId, [FromBody] bool enabled,
        [FromServices] IdentityDbContext database,
        [FromServices] IManagementAuditWriter audit,
        CancellationToken ct)
    {
        var target = await database.AppRegistrations.SingleOrDefaultAsync(a => a.AppId == appId, ct);
        var source = await database.AppRegistrations.SingleOrDefaultAsync(a => a.AppId == sourceAppId, ct);
        if (target == null || source == null) return NotFound();
        if (source.Id == target.Id || enabled && (await database.EmbeddedApprovals.CountAsync(
            x => x.AppId == source.Id || x.AppId == target.Id, ct) != 2))
            return BadRequest();
        var edge = await database.EmbeddedTrusts.SingleOrDefaultAsync(
            x => x.SourceId == source.Id && x.TargetId == target.Id, ct);
        if (enabled && edge == null)
            database.EmbeddedTrusts.Add(new EmbeddedTrust { SourceId = source.Id, TargetId = target.Id });
        if (!enabled && edge != null) database.EmbeddedTrusts.Remove(edge);
        await AuditAdminAsync(audit, "embedded_trust_changed", "AppRegistration", target.AppId,
            $"Handoff from {source.AppId}: {enabled}", ct);
        await database.SaveChangesAsync(ct);
        return Ok(new { enabled });
    }

    [HttpPut("apps/{appId}/exchange-trusts/{sourceAppId}/delegation")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> SetDelegation(
        string appId, string sourceAppId, [FromBody] bool enabled,
        [FromServices] IAppRegistrationRepository apps,
        [FromServices] IdentityDbContext database,
        [FromServices] IManagementAuditWriter auditWriter,
        [FromServices] IUnitOfWork unitOfWork,
        CancellationToken cancellationToken)
    {
        var target = await apps.GetByAppIdAsync(appId, cancellationToken);
        var source = await apps.GetByAppIdAsync(sourceAppId, cancellationToken);
        if (target == null || source == null) return NotFound();
        var edge = await database.AppExchangeTrusts.SingleOrDefaultAsync(
            t => t.AppRegistrationId == target.Id && t.SourceAppRegistrationId == source.Id, cancellationToken);
        if (edge == null) return NotFound();
        edge.AllowDelegation = enabled;
        await AuditAdminAsync(auditWriter,
            enabled ? "app_delegation_approved" : "app_delegation_revoked",
            "AppRegistration", target.AppId, $"Access token delegation from {source.AppId}: {enabled}",
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);
        return Ok(new { enabled = edge.AllowDelegation });
    }

    /// <summary>
    /// DELETE /api/admin/apps/{appId}/exchange-trusts/{sourceAppId} — revokes a trust edge.
    /// Sessions already exchanged through the edge do not end: they are bound to this application
    /// and its admission records, and must be terminated through application revocation.
    /// </summary>
    [HttpDelete("apps/{appId}/exchange-trusts/{sourceAppId}")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> RemoveExchangeTrust(
        string appId,
        string sourceAppId,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] IAppExchangeTrustRepository exchangeTrustRepository,
        [FromServices] IManagementAuditWriter auditWriter,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IdentityDbContext dbContext,
        CancellationToken cancellationToken)
    {
        var app = await appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));

        var sourceApp = await appRegistrationRepository.GetByAppIdAsync(sourceAppId, cancellationToken);
        if (sourceApp == null) return NotFound(new ErrorResponse("Source app not found."));

        if (!await exchangeTrustRepository.RemoveAsync(app.Id, sourceApp.Id, cancellationToken))
            return NotFound(new ErrorResponse("Exchange trust not found."));

        await AuditAdminAsync(
            auditWriter,
            "app_exchange_trust_removed",
            "AppRegistration",
            appId,
            $"Application no longer accepts refresh tokens issued to {sourceApp.AppId}",
            cancellationToken);
        try
        {
            await unitOfWork.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateConcurrencyException exception) when (
            exception.Entries.Count == 1 &&
            exception.Entries[0].Entity is AppExchangeTrustEntity)
        {
            // Another request deleted the edge after this request loaded it. SaveChanges rolled its
            // audit insert back with the failed delete; clear both staged entries so this scoped
            // context cannot persist the losing audit in a later save.
            dbContext.ChangeTracker.Clear();
            return NotFound(new ErrorResponse("Exchange trust not found."));
        }

        return Ok(new OperationResponse(true, "Exchange trust removed."));
    }

    [HttpGet("apps/{appId}/wechat-users")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> GetWechatUsers(
        string appId,
        [FromServices] IdentityDbContext dbContext,
        CancellationToken cancellationToken)
    {
        var app = await dbContext.AppRegistrations.AsNoTracking().FirstOrDefaultAsync(
            item => item.AppIdNormalized == IdentityValueNormalizer.Normalize(appId), cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));

        var provider = IdentityValueNormalizer.Normalize(IdentityConstants.AuthMethodWechat);
        var rows = await dbContext.AppWechatAccesses.AsNoTracking()
            .Where(access => access.AppRegistrationId == app.Id)
            .Join(dbContext.UserLogins.AsNoTracking().Where(login => login.ProviderNameNormalized == provider),
                access => access.UserLoginId, login => login.Id, (access, login) => new { access, login })
            .OrderByDescending(item => item.access.CreatedAt)
            .ToListAsync(cancellationToken);

        // Mask in memory because SensitiveDataMasker cannot be translated to SQL.
        var users = rows.Select(item => new AdminWechatUserResponse(
            item.login.Id.ToString(), item.login.AccountId.ToString(),
            SensitiveDataMasker.MaskOpenId(item.login.ProviderUserId),
            item.access.ApprovalSource.ToString(), item.access.IsActive,
            item.access.CreatedAt.ToUnixTimeSeconds())).ToList();
        return Ok((IReadOnlyList<AdminWechatUserResponse>)users);
    }

    /// <summary>
    /// POST /api/admin/apps/{appId}/wechat-users/{loginId}/restore — restores revoked WeChat
    /// admission. User-initiated rebinding <b>does not</b> clear revoked state (see
    /// <c>WechatAdmissionService.EnsureAccessAsync</c>), so restoration is only possible through
    /// this endpoint.
    /// </summary>
    [HttpPost("apps/{appId}/wechat-users/{loginId:guid}/restore")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> RestoreWechatUser(
        string appId,
        Guid loginId,
        [FromServices] IdentityDbContext dbContext,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        var app = await dbContext.AppRegistrations.FirstOrDefaultAsync(
            item => item.AppIdNormalized == IdentityValueNormalizer.Normalize(appId), cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));
        var access = await dbContext.AppWechatAccesses.FirstOrDefaultAsync(
            item => item.AppRegistrationId == app.Id && item.UserLoginId == loginId, cancellationToken);
        if (access == null) return NotFound(new ErrorResponse("WeChat application access not found."));

        access.IsActive = true;
        await AuditAdminAsync(
            auditWriter,
            "app_wechat_user_restored",
            "AppRegistration",
            appId,
            "Administrator restored a WeChat identity for the application",
            cancellationToken);
        await dbContext.SaveChangesAsync(cancellationToken);
        return Ok(new OperationResponse(true, "WeChat application access restored."));
    }

    [HttpDelete("apps/{appId}/wechat-users/{loginId:guid}")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> RevokeWechatUser(
        string appId,
        Guid loginId,
        [FromServices] IdentityDbContext dbContext,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        var app = await dbContext.AppRegistrations.FirstOrDefaultAsync(
            item => item.AppIdNormalized == IdentityValueNormalizer.Normalize(appId), cancellationToken);
        if (app == null) return NotFound(new ErrorResponse("App not found."));
        var access = await dbContext.AppWechatAccesses.FirstOrDefaultAsync(
            item => item.AppRegistrationId == app.Id && item.UserLoginId == loginId, cancellationToken);
        if (access == null) return NotFound(new ErrorResponse("WeChat application access not found."));

        var revoked = await RevokeAppAccessAsync<AppWechatAccessEntity>(
            dbContext,
            access.Id,
            item => item.IsActive = false,
            token => token.AppId == app.AppId && token.WechatUserLoginId == loginId && !token.IsRevoked,
            async operationCancellationToken => await AuditAdminAsync(
                auditWriter,
                "app_wechat_user_revoked",
                "AppRegistration",
                appId,
                "Administrator revoked a WeChat identity for the application",
                operationCancellationToken),
            cancellationToken);
        if (!revoked) return NotFound(new ErrorResponse("WeChat application access not found."));
        return Ok(new OperationResponse(true, "WeChat application access revoked."));
    }

    [HttpPut("apps/{appId}/ldap-policy")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> UpdateLdapPolicy(
        string appId,
        [FromBody] AdminUpdateLdapPolicyRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        var app = await appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null)
        {
            return NotFound(new ErrorResponse("App not found."));
        }

        if (!Enum.TryParse<LdapLoginMode>(request.Mode, true, out var mode) ||
            !Enum.IsDefined(mode))
        {
            return BadRequest(new ErrorResponse("Invalid LDAP login mode."));
        }

        var before = app.LdapLoginMode;
        app.LdapLoginMode = mode;

        await AuditAdminAsync(
            auditWriter,
            "app_ldap_policy_updated",
            "AppRegistration",
            appId,
            $"LDAP login mode changed from {before} to {mode}",
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);

        return Ok(new OperationResponse(true, "LDAP login policy updated."));
    }

    [HttpGet("apps/{appId}/ldap-users")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> GetLdapUsers(
        string appId,
        [FromServices] IdentityDbContext dbContext,
        CancellationToken cancellationToken)
    {
        var app = await dbContext.AppRegistrations.AsNoTracking()
            .FirstOrDefaultAsync(
                item => item.AppIdNormalized == IdentityValueNormalizer.Normalize(appId),
                cancellationToken);
        if (app == null)
        {
            return NotFound(new ErrorResponse("App not found."));
        }

        var users = await dbContext.AppLdapAccesses.AsNoTracking()
            .Where(access => access.AppRegistrationId == app.Id)
            .Join(dbContext.LdapCredentials.AsNoTracking(),
                access => access.LdapCredentialId,
                credential => credential.Id,
                (access, credential) => new { access, credential })
            .OrderByDescending(item => item.access.CreatedAt)
            .Select(item => new AdminLdapUserResponse(
                item.credential.Id.ToString(),
                item.credential.AccountId.ToString(),
                item.credential.UserPrincipalName,
                item.credential.SamAccountName,
                item.credential.DirectoryKey,
                item.access.ApprovalSource.ToString(),
                item.access.IsActive,
                item.access.CreatedAt.ToUnixTimeSeconds()))
            .ToListAsync(cancellationToken);

        return Ok((IReadOnlyList<AdminLdapUserResponse>)users);
    }

    [HttpGet("ldap/directories")]
    [Authorize(Policy = "AdminSession")]
    public IActionResult GetLdapDirectories([FromServices] LdapOptions options)
    {
        return Ok(options.Directories.Select(directory => new
        {
            directory.Key,
            IsDefault = string.Equals(
                directory.Key,
                options.DefaultDirectoryKey,
                StringComparison.OrdinalIgnoreCase)
        }));
    }

    [HttpPost("apps/{appId}/ldap-users")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> AddLdapUser(
        string appId,
        [FromBody] AdminAddLdapUserRequest request,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] ILdapDirectoryClient directoryClient,
        [FromServices] ILdapAccountService ldapAccountService,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.DirectoryKey) ||
            string.IsNullOrWhiteSpace(request.Username))
        {
            return BadRequest(new ErrorResponse("Directory key and username are required."));
        }

        var app = await appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null)
        {
            return NotFound(new ErrorResponse("App not found."));
        }

        LdapDirectoryIdentity? identity;
        try
        {
            identity = await directoryClient.FindUserAsync(
                request.DirectoryKey.Trim(),
                request.Username.Trim(),
                cancellationToken);
        }
        catch (KeyNotFoundException)
        {
            return BadRequest(new ErrorResponse("LDAP directory is not configured."));
        }
        catch (LdapDirectoryUnavailableException exception)
        {
            _logger.LogError(exception, "LDAP directory unavailable while adding an application user");
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new ErrorResponse("Directory service unavailable."));
        }

        if (identity == null)
        {
            return NotFound(new ErrorResponse("LDAP user not found."));
        }
        if (!identity.IsEnabled)
        {
            return BadRequest(new ErrorResponse("LDAP user is disabled."));
        }

        var actorId = GetAdminIdentity().ActorId;
        var result = await ldapAccountService.ProvisionAsync(
            identity,
            app,
            LdapAccessApprovalSource.Admin,
            actorId,
            cancellationToken,
            async provisioned => await AuditAdminAsync(
                auditWriter,
                "app_ldap_user_approved",
                "AppRegistration",
                appId,
                $"Administrator approved LDAP identity {identity.ObjectGuid} for the application",
                cancellationToken));

        return Ok(new AdminLdapUserResponse(
            result.Credential.Id.ToString(),
            result.Account.Id.ToString(),
            result.Credential.UserPrincipalName,
            result.Credential.SamAccountName,
            result.Credential.DirectoryKey,
            result.Access.ApprovalSource.ToString(),
            result.Access.IsActive,
            result.Access.CreatedAt.ToUnixTimeSeconds()));
    }

    [HttpDelete("apps/{appId}/ldap-users/{credentialId:guid}")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> RevokeLdapUser(
        string appId,
        Guid credentialId,
        [FromServices] IdentityDbContext dbContext,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        var app = await dbContext.AppRegistrations.FirstOrDefaultAsync(
            item => item.AppIdNormalized == IdentityValueNormalizer.Normalize(appId),
            cancellationToken);
        if (app == null)
        {
            return NotFound(new ErrorResponse("App not found."));
        }

        var access = await dbContext.AppLdapAccesses.FirstOrDefaultAsync(item =>
            item.AppRegistrationId == app.Id && item.LdapCredentialId == credentialId,
            cancellationToken);
        if (access == null)
        {
            return NotFound(new ErrorResponse("LDAP application access not found."));
        }

        var revoked = await RevokeAppAccessAsync<AppLdapAccessEntity>(
            dbContext,
            access.Id,
            item => item.IsActive = false,
            token => token.AppId == app.AppId && token.LdapCredentialId == credentialId && !token.IsRevoked,
            async operationCancellationToken => await AuditAdminAsync(
                auditWriter,
                "app_ldap_user_revoked",
                "AppRegistration",
                appId,
                $"Administrator revoked LDAP credential {credentialId} from the application",
                operationCancellationToken),
            cancellationToken);
        if (!revoked)
        {
            return NotFound(new ErrorResponse("LDAP application access not found."));
        }

        return Ok(new OperationResponse(true, "LDAP application access revoked."));
    }

    [HttpPost("apps/{appId}/reset-secret")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> ResetAppSecret(
        string appId,
        [FromServices] IAppRegistrationRepository appRegistrationRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken = default,
        [FromServices] AppSecretVerificationCache? secretCache = null)
    {
        var app = await appRegistrationRepository.GetByAppIdAsync(appId, cancellationToken);
        if (app == null)
        {
            return NotFound(new ErrorResponse("App not found."));
        }

        // A Public client holds no secret; minting one here would break the Public ⇔ empty-hash
        // invariant. The rejection names neither the stored type nor the hash state.
        if (app.ClientType == OidcClientType.Public)
        {
            return BadRequest(new ErrorResponse("The application does not support a secret reset."));
        }

        var newAppSecret = NewAppSecret();
        app.AppSecretHash = BCrypt.Net.BCrypt.HashPassword(newAppSecret);

        await AuditAdminAsync(
            auditWriter,
            "app_secret_reset",
            "AppRegistration",
            appId,
            $"Admin reset the application secret for {app.AppName}",
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);
        secretCache?.Invalidate(app.AppId);

        return Ok(new AdminCreateAppResponse(
            app.AppId,
            newAppSecret,
            app.AppName,
            app.CallbackUrl ?? string.Empty,
            app.CallbackExpiresAt.HasValue ? app.CallbackExpiresAt.Value.ToUnixTimeSeconds() : null));
    }

    [HttpPost("tokens/revoke")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> RevokeRefreshToken(
        [FromBody] AdminRevokeRefreshTokenRequest request,
        [FromServices] IRefreshTokenRepository refreshTokenRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.RefreshToken))
        {
            return BadRequest(new ErrorResponse("Refresh token cannot be empty."));
        }

        var refreshToken = await refreshTokenRepository.GetByTokenValueAsync(
            request.RefreshToken.Trim(), cancellationToken);
        if (refreshToken == null)
        {
            return BadRequest(new ErrorResponse("Refresh token not found."));
        }

        refreshToken.IsRevoked = true;

        await AuditAdminAsync(
            auditWriter,
            "refresh_token_revoked",
            "RefreshToken",
            refreshToken.AccountId.ToString(),
            "Admin revoked refresh token",
            cancellationToken);
        await unitOfWork.SaveChangesAsync(cancellationToken);

        return Ok(new OperationResponse(true, "Refresh token revoked."));
    }

    /// <summary>
    /// The <c>EV-15</c> view: the non-sensitive identity sessions of one account, newest
    /// authentication first. An unknown account answers 404 — unlike the login-history endpoint
    /// of the same path family, which answers an empty page, this endpoint names a concrete
    /// subject whose existence is the primary fact.
    /// </summary>
    [HttpGet("users/{userId:guid}/identity-sessions")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> GetUserIdentitySessions(
        Guid userId,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        [FromServices] IAccountRepository accountRepository,
        [FromServices] IIdentitySessionRepository identitySessionRepository,
        CancellationToken cancellationToken)
    {
        if (await accountRepository.GetByIdAsync(userId, cancellationToken) is null)
        {
            return NotFound(new ErrorResponse("User not found."));
        }

        var now = DateTimeOffset.UtcNow;
        var paging = PageRequest.Normalize(page, pageSize);
        var total = await identitySessionRepository.CountByAccountAsync(userId, cancellationToken);
        var sessions = await identitySessionRepository.ListByAccountAsync(
            userId, paging.PageSize, paging.Skip, cancellationToken);

        var items = sessions
            .Select(session => new AdminIdentitySessionItemResponse(
                session.Id,
                IdentitySessionStore.Classify(session, now).ToString().ToLowerInvariant(),
                session.AuthMethod,
                session.AuthTime.ToUnixTimeSeconds(),
                session.LastSeenAt.ToUnixTimeSeconds(),
                session.IdleExpiresAt.ToUnixTimeSeconds(),
                session.AbsoluteExpiresAt.ToUnixTimeSeconds(),
                session.RevokedAt?.ToUnixTimeSeconds(),
                session.RevocationReason))
            .ToList();

        return Ok(new PagedResponse<AdminIdentitySessionItemResponse>(items, total, paging.Page, paging.PageSize));
    }

    /// <summary>
    /// The <c>EV-15</c> transaction: lock the named session, revoke it with reason
    /// <c>administrative</c> (the first fact stays authoritative, so revoking an already-revoked
    /// session is an idempotent success), revoke every interactive family bound to it, and write
    /// the audit row — all in one retryable unit. A session that does not exist or belongs to
    /// another account answers 404.
    /// </summary>
    [HttpPost("users/{userId:guid}/identity-sessions/{sessionId:guid}/revoke")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> RevokeUserIdentitySession(
        Guid userId,
        Guid sessionId,
        [FromServices] IdentityDbContext dbContext,
        [FromServices] IIdentitySessionRepository identitySessionRepository,
        [FromServices] IRefreshTokenRepository refreshTokenRepository,
        [FromServices] IUnitOfWork unitOfWork,
        [FromServices] IManagementAuditWriter auditWriter,
        CancellationToken cancellationToken)
    {
        var result = await dbContext.ExecuteTransactionalAsync(async (transaction, operationToken) =>
        {
            var lockedSession = await identitySessionRepository.LockByIdAsync(sessionId, operationToken);
            if (lockedSession is null || lockedSession.AccountId != userId)
            {
                await transaction.RollbackAsync(operationToken);
                return (Found: false, AlreadyRevoked: false);
            }

            var alreadyRevoked = lockedSession.RevokedAt is not null;
            if (!alreadyRevoked)
            {
                // The first fact stays authoritative: MarkRevokedAsync matches only an
                // unrevoked row, so an idempotent retry changes nothing.
                await dbContext.IdentitySessions
                    .Where(row => row.Id == sessionId && row.RevokedAt == null)
                    .ExecuteUpdateAsync(setters => setters
                        .SetProperty(row => row.RevokedAt, DateTimeOffset.UtcNow)
                        .SetProperty(row => row.RevocationReason, "administrative"),
                        operationToken);
                await refreshTokenRepository.RevokeBySessionAsync(sessionId, operationToken);
            }

            await AuditAdminAsync(
                auditWriter,
                "identity_session_revoked",
                "IdentitySession",
                sessionId.ToString("D"),
                alreadyRevoked ? $"account:{userId};already_revoked" : $"account:{userId}",
                operationToken,
                correlationId: HttpContext.GetCorrelationId());
            await unitOfWork.SaveChangesAsync(operationToken);
            await transaction.CommitAsync(operationToken);
            return (Found: true, AlreadyRevoked: alreadyRevoked);
        }, cancellationToken);

        if (!result.Found)
        {
            return NotFound(new ErrorResponse("Identity session not found."));
        }

        return Ok(new OperationResponse(
            true,
            result.AlreadyRevoked
                ? "Identity session was already revoked."
                : "Identity session revoked."));
    }

    [HttpGet("users/{userId:guid}/login-history")]
    [Authorize(Policy = "AdminSession")]
    public async Task<IActionResult> GetUserLoginHistory(
        Guid userId,
        [FromQuery] int? page,
        [FromQuery] int? pageSize,
        [FromServices] ILoginHistoryRepository loginHistoryRepository,
        CancellationToken cancellationToken)
    {
        var paging = PageRequest.Normalize(page, pageSize);

        var total = await loginHistoryRepository.CountByAccountIdAsync(userId, cancellationToken);
        var histories = await loginHistoryRepository.GetByAccountIdAsync(
            userId, paging.PageSize, paging.Skip, cancellationToken);

        var items = histories.Select(h => new AdminLoginHistoryItemResponse(
            h.AuthMethod,
            h.EventType,
            h.ClientIp ?? string.Empty,
            h.UserAgent ?? string.Empty,
            h.FailureReason,
            h.AppId,
            h.CreatedAt.ToUnixTimeSeconds())).ToList();

        return Ok(new PagedResponse<AdminLoginHistoryItemResponse>(items, total, paging.Page, paging.PageSize));
    }

    /// <summary>
    /// The audit actor of the current request, resolved through the single SignaCore operator read
    /// point on top of the shared management session. A principal that does not resolve yields no
    /// actor; authorization keeps such principals away from these endpoints.
    /// </summary>
    private (Guid? ActorId, string? ActorName) GetAdminIdentity() => _operatorReader.Read(User);

    private string? GetClientIp() => HttpContext.GetClientIp();

    /// <summary>The one generator of every application secret: 256 bits of CSPRNG as base64.</summary>
    private static string NewAppSecret() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    /// <summary>
    /// The one audit shape of every administrative action: the interactive-admin operator of the
    /// current session and the forwarded client IP. Only the call sites that historically recorded
    /// a correlation id pass <paramref name="correlationId"/>; every other record keeps it empty.
    /// </summary>
    private ValueTask AuditAdminAsync(
        IManagementAuditWriter auditWriter,
        string action,
        string targetType,
        string targetId,
        string description,
        CancellationToken cancellationToken,
        string? correlationId = null)
    {
        var (actorId, actorName) = GetAdminIdentity();
        return ManagementActionAudit.RecordAsync(
            auditWriter, ManagementActionAudit.AdminSource,
            action, targetType, targetId,
            actorId, actorName, description, GetClientIp(), correlationId,
            cancellationToken: cancellationToken);
    }
}
