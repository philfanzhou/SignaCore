using Microsoft.EntityFrameworkCore;
using SignaCore.Database;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using SignaCore.Tests.TestSupport;
using Xunit;

namespace SignaCore.Tests.Database;

public class CleanupBatchRepositoryTests
{
    [Fact]
    public async Task RemoveOlderThanAsync_DeletesABacklogAcrossBoundedBatches()
    {
        await using var database = await SqliteTestDatabase.CreateAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var cutoff = DateTimeOffset.UtcNow.AddDays(-1);
        var oldTimestamp = cutoff.AddDays(-10);
        var oldRows = Enumerable.Range(0, IdentityConstants.CleanupBatchSize + 1)
            .Select(_ => new LoginHistoryEntity
            {
                Id = Guid.NewGuid(),
                Username = "cleanup-user",
                AuthMethod = IdentityConstants.GrantTypePassword,
                EventType = "login_success",
                CreatedAt = oldTimestamp
            })
            .ToList();
        var kept = new LoginHistoryEntity
        {
            Id = Guid.NewGuid(),
            Username = "cleanup-user",
            AuthMethod = IdentityConstants.GrantTypePassword,
            EventType = "login_success",
            CreatedAt = cutoff.AddHours(1)
        };
        database.Context.LoginHistories.AddRange(oldRows);
        database.Context.LoginHistories.Add(kept);
        await database.Context.SaveChangesAsync(cancellationToken);

        var deleted = await new LoginHistoryRepository(database.Context)
            .RemoveOlderThanAsync(cutoff, cancellationToken);

        Assert.Equal(oldRows.Count, deleted);
        var remaining = await database.Context.LoginHistories
            .AsNoTracking()
            .Select(row => row.Id)
            .ToListAsync(cancellationToken);
        Assert.Equal(kept.Id, Assert.Single(remaining));
    }

    [Fact]
    public async Task RemoveExpiredAndRevokedAsync_DeletesLegacyBacklogAcrossBoundedBatches()
    {
        await using var database = await SqliteTestDatabase.CreateAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var now = DateTimeOffset.UtcNow;
        var expiredAt = now.AddHours(-2);
        var expiredRows = Enumerable.Range(0, IdentityConstants.CleanupBatchSize + 1)
            .Select(_ => CreateLegacyToken(expiredAt))
            .ToList();
        var live = CreateLegacyToken(now.AddHours(1));
        database.Context.RefreshTokens.AddRange(expiredRows);
        database.Context.RefreshTokens.Add(live);
        await database.Context.SaveChangesAsync(cancellationToken);

        var deleted = await new RefreshTokenRepository(database.Context)
            .RemoveExpiredAndRevokedAsync(cancellationToken);

        Assert.Equal(expiredRows.Count, deleted);
        var remaining = await database.Context.RefreshTokens
            .AsNoTracking()
            .Select(row => row.Id)
            .ToListAsync(cancellationToken);
        Assert.Equal(live.Id, Assert.Single(remaining));
    }

    [Fact]
    public async Task RemoveInteractiveFamiliesAsync_DrainsMoreThanOneBoundedCandidateBatch()
    {
        await using var database = await SqliteTestDatabase.CreateAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var now = DateTimeOffset.UtcNow;
        var accountId = Guid.NewGuid();
        var credentialId = Guid.NewGuid();
        var appId = Guid.NewGuid();
        var sessionId = Guid.NewGuid();
        database.Context.Accounts.Add(new AccountEntity
        {
            Id = accountId,
            IsActive = true,
            CreatedAt = now
        });
        database.Context.PasswordCredentials.Add(new PasswordCredentialEntity
        {
            Id = credentialId,
            AccountId = accountId,
            Username = "cleanup-family-user",
            PasswordHash = "hash",
            CreatedAt = now
        });
        database.Context.AppRegistrations.Add(new AppRegistrationEntity
        {
            Id = appId,
            AppId = "cleanup-family-app",
            AppIdNormalized = "cleanup-family-app",
            AppSecretHash = "hash",
            AppName = "Cleanup Family",
            IsActive = true,
            CreatedAt = now
        });
        database.Context.IdentitySessions.Add(new IdentitySessionEntity
        {
            Id = sessionId,
            AccountId = accountId,
            PasswordCredentialId = credentialId,
            AuthMethod = IdentityConstants.AuthMethodPassword,
            AuthTime = now.AddHours(-3),
            LastSeenAt = now.AddHours(-3),
            IdleExpiresAt = now.AddHours(1),
            AbsoluteExpiresAt = now.AddDays(1)
        });
        await database.Context.SaveChangesAsync(cancellationToken);

        var expiredRoots = Enumerable.Range(0, IdentityConstants.CleanupBatchSize + 1)
            .Select(_ => CreateInteractiveRoot(sessionId, now))
            .ToList();
        var liveRoot = CreateInteractiveRoot(sessionId, now, expiresAt: now.AddDays(7));
        database.Context.RefreshTokens.AddRange(expiredRoots);
        database.Context.RefreshTokens.Add(liveRoot);
        await database.Context.SaveChangesAsync(cancellationToken);
        database.Context.ChangeTracker.Clear();

        var deleted = await new RefreshTokenRepository(database.Context)
            .RemoveInteractiveFamiliesAsync(now, cancellationToken);

        Assert.Equal(expiredRoots.Count, deleted);
        var remaining = await database.Context.RefreshTokens
            .AsNoTracking()
            .Select(row => row.Id)
            .ToListAsync(cancellationToken);
        Assert.Equal(liveRoot.Id, Assert.Single(remaining));
    }

    private static RefreshTokenEntity CreateLegacyToken(DateTimeOffset expiresAt)
    {
        var id = Guid.NewGuid();
        return new RefreshTokenEntity
        {
            Id = id,
            FamilyId = id,
            AccountId = Guid.NewGuid(),
            TokenValue = $"cleanup-legacy-{id:N}",
            CreatedAt = expiresAt.AddDays(-30),
            ExpiresAt = expiresAt,
            IsRevoked = false,
            AppId = "cleanup-legacy-app"
        };
    }

    private static RefreshTokenEntity CreateInteractiveRoot(
        Guid sessionId,
        DateTimeOffset now,
        DateTimeOffset? expiresAt = null)
    {
        var id = Guid.NewGuid();
        return new RefreshTokenEntity
        {
            Id = id,
            FamilyId = id,
            AccountId = Guid.NewGuid(),
            TokenValue = $"cleanup-family-{id:N}",
            CreatedAt = now.AddHours(-3),
            ExpiresAt = expiresAt ?? now.AddHours(-1),
            IsRevoked = false,
            AppId = "cleanup-family-app",
            IdentitySessionId = sessionId,
            Scope = "openid profile",
            AuthTime = now.AddHours(-3)
        };
    }
}
