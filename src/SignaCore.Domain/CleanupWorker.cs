using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SignaCore.Domain.Keys;
using SignaCore.Domain.Services;
using SignaCore.Database;
using SignaCore.Database.RateLimiting;
using SignaCore.Database.Repositories;

namespace SignaCore.Domain;

public class CleanupWorker : BackgroundService
{
    private readonly IServiceProvider _serviceProvider;
    private readonly IKeyManager _keyManager;
    private readonly ILogger<CleanupWorker> _logger;
    private readonly TimeSpan _interval = TimeSpan.FromHours(IdentityConstants.CleanupIntervalHours);

    public CleanupWorker(IServiceProvider serviceProvider, IKeyManager keyManager, ILogger<CleanupWorker> logger)
    {
        _serviceProvider = serviceProvider;
        _keyManager = keyManager;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Cleanup background service started");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await CleanupExpiredDataAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Cleanup task failed");
            }

            await Task.Delay(_interval, stoppingToken);
        }
    }

    private async Task CleanupExpiredDataAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _logger.LogInformation("Starting cleanup of expired data...");

        using var scope = _serviceProvider.CreateScope();
        var refreshTokenRepo = scope.ServiceProvider.GetRequiredService<IRefreshTokenRepository>();
        var appRegRepo = scope.ServiceProvider.GetRequiredService<IAppRegistrationRepository>();
        var securityKeyRepo = scope.ServiceProvider.GetRequiredService<ISecurityKeyRepository>();
        var loginAttemptRepo = scope.ServiceProvider.GetRequiredService<ILoginAttemptRepository>();
        var loginHistoryRepo = scope.ServiceProvider.GetRequiredService<ILoginHistoryRepository>();
        var authorizationRequestStore = scope.ServiceProvider.GetRequiredService<IAuthorizationRequestStore>();
        var identitySessionStore = scope.ServiceProvider.GetRequiredService<IIdentitySessionStore>();
        var otpRepo = scope.ServiceProvider.GetService<IOtpRepository>();

        var deletedTokens = await refreshTokenRepo.RemoveExpiredAndRevokedAsync(cancellationToken);
        if (deletedTokens > 0)
        {
            _logger.LogInformation("Deleted {Count} expired/revoked refresh tokens", deletedTokens);
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (scope.ServiceProvider.GetService<IdentityDbContext>() is { } database)
        {
            var cutoff = DateTimeOffset.UtcNow;
            var expired = database.EmbeddedTransactions.Where(x => x.RetainUntil <= cutoff);
            if (await expired.AnyAsync(cancellationToken))
                await expired.ExecuteDeleteAsync(cancellationToken);
        }

        var deletedAuthorizationRequests = await authorizationRequestStore.CleanupExpiredAsync(
            DateTimeOffset.UtcNow,
            cancellationToken);
        if (deletedAuthorizationRequests > 0)
        {
            _logger.LogInformation(
                "Deleted {Count} expired authorization request continuations",
                deletedAuthorizationRequests);
        }

        cancellationToken.ThrowIfCancellationRequested();
        var logoutRequestStore = scope.ServiceProvider.GetRequiredService<ILogoutRequestStore>();
        var deletedLogoutRequests = await logoutRequestStore.CleanupExpiredAsync(
            DateTimeOffset.UtcNow,
            cancellationToken);
        if (deletedLogoutRequests > 0)
        {
            _logger.LogInformation(
                "Deleted {Count} expired logout requests",
                deletedLogoutRequests);
        }

        cancellationToken.ThrowIfCancellationRequested();
        var authorizationCodeStore = scope.ServiceProvider.GetRequiredService<IAuthorizationCodeStore>();
        var deletedAuthorizationCodes = await authorizationCodeStore.CleanupExpiredAsync(
            DateTimeOffset.UtcNow,
            cancellationToken);
        if (deletedAuthorizationCodes > 0)
        {
            _logger.LogInformation(
                "Deleted {Count} expired authorization codes",
                deletedAuthorizationCodes);
        }

        // Interactive refresh families go after the code segment (so a family is deleted only once
        // no retained code links its root) and before the session segment (the restrictive session
        // reference would otherwise block the session delete). Child-first, whole families only.
        cancellationToken.ThrowIfCancellationRequested();
        var refreshTokenFamilyStore = scope.ServiceProvider.GetRequiredService<IRefreshTokenFamilyStore>();
        var deletedFamilyMembers = await refreshTokenFamilyStore.CleanupExpiredAsync(
            DateTimeOffset.UtcNow,
            cancellationToken);
        if (deletedFamilyMembers > 0)
        {
            _logger.LogInformation(
                "Deleted {Count} expired interactive refresh family members",
                deletedFamilyMembers);
        }

        cancellationToken.ThrowIfCancellationRequested();
        var deletedIdentitySessions = await identitySessionStore.CleanupExpiredAsync(
            DateTimeOffset.UtcNow,
            cancellationToken);
        if (deletedIdentitySessions > 0)
        {
            _logger.LogInformation(
                "Deleted {Count} expired identity sessions",
                deletedIdentitySessions);
        }

        // Bounded batches until one deletes nothing or the per-round cap is reached; whatever is
        // left waits for the next round. Never swept on a request path.
        var managementBearerCleanup = scope.ServiceProvider.GetRequiredService<IManagementBearerSessionCleanup>();
        var managementBearerNow = DateTimeOffset.UtcNow;
        var deletedManagementBearerSessions = 0;
        for (var batch = 0; batch < IdentityConstants.ManagementBearerCleanupMaxBatchesPerRound; batch++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var deleted = await managementBearerCleanup.CleanupExpiredAsync(managementBearerNow, cancellationToken);
            deletedManagementBearerSessions += deleted;
            if (deleted == 0)
            {
                break;
            }
        }

        if (deletedManagementBearerSessions > 0)
        {
            _logger.LogInformation(
                "Deleted {Count} expired management bearer sessions",
                deletedManagementBearerSessions);
        }

        // The shared OIDC rate-limit budget exists only on PostgreSQL. The store keeps every row
        // whose window expired less than the retention period ago, so a live window is never
        // deleted. An unavailable store ends this segment for the round; the failure itself is
        // never logged, because it can name the database host.
        var oidcRateLimitStore = scope.ServiceProvider.GetService<IOidcRateLimitStore>();
        if (oidcRateLimitStore is not null)
        {
            var deletedBuckets = 0;
            for (var batch = 0; batch < IdentityConstants.OidcRateLimitCleanupMaxBatchesPerRound; batch++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var deleted = await oidcRateLimitStore.DeleteExpiredAsync(cancellationToken);
                if (deleted is null)
                {
                    _logger.LogWarning("OIDC rate-limit bucket cleanup skipped: the budget store is unavailable");
                    break;
                }

                deletedBuckets += deleted.Value;
                if (deleted.Value == 0)
                {
                    break;
                }
            }

            if (deletedBuckets > 0)
            {
                _logger.LogInformation("Deleted {Count} expired OIDC rate-limit buckets", deletedBuckets);
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        var deactivatedApps = await appRegRepo.DeactivateExpiredCallbacksAsync(
            DateTimeOffset.UtcNow,
            cancellationToken);
        if (deactivatedApps > 0)
        {
            _logger.LogInformation("Deactivated {Count} expired app registrations", deactivatedApps);
        }

        cancellationToken.ThrowIfCancellationRequested();
        await securityKeyRepo.RemoveExpiredInactiveAsync(cancellationToken);

        cancellationToken.ThrowIfCancellationRequested();
        var lockoutCleanupCutoff = DateTimeOffset.UtcNow.AddDays(-1);
        await loginAttemptRepo.RemoveExpiredAsync(lockoutCleanupCutoff, cancellationToken);

        if (otpRepo != null)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var now = DateTimeOffset.UtcNow;
            var deletedOtps = await otpRepo.RemoveInactiveAsync(
                now.AddDays(-2),
                now,
                cancellationToken);
            if (deletedOtps > 0)
                _logger.LogInformation("Deleted {Count} inactive SMS OTP challenges", deletedOtps);
        }

        cancellationToken.ThrowIfCancellationRequested();
        var loginHistoryCutoff = DateTimeOffset.UtcNow.AddDays(-IdentityConstants.LoginHistoryRetentionDays);
        var deletedHistories = await loginHistoryRepo.RemoveOlderThanAsync(
            loginHistoryCutoff,
            cancellationToken);
        if (deletedHistories > 0)
        {
            _logger.LogInformation("Deleted {Count} old login history records", deletedHistories);
        }

        cancellationToken.ThrowIfCancellationRequested();
        if (await _keyManager.NeedsKeyRotationAsync(cancellationToken))
        {
            cancellationToken.ThrowIfCancellationRequested();
            await _keyManager.RotateKeyAsync(cancellationToken);
        }

        _logger.LogInformation("Cleanup task completed");
    }
}
