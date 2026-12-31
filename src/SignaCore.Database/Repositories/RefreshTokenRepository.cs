using Microsoft.EntityFrameworkCore;
using SignaCore.Database.Entity;

namespace SignaCore.Database.Repositories;

public class RefreshTokenRepository : IRefreshTokenRepository
{
    private const string SqliteProviderName = "Microsoft.EntityFrameworkCore.Sqlite";

    private readonly IdentityDbContext _dbContext;

    public RefreshTokenRepository(IdentityDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<RefreshTokenEntity?> GetByTokenValueAsync(
        string tokenValue,
        CancellationToken cancellationToken = default)
    {
        var confidentialDigest = RefreshTokenDigest.Compute(tokenValue);
        var publicDigest = RefreshTokenDigest.ComputePublic(tokenValue);
        var matches = await _dbContext.RefreshTokens
            .Where(r => r.TokenValue == confidentialDigest || r.TokenValue == publicDigest)
            .Take(2)
            .ToListAsync(cancellationToken);
        // An impossible-to-issue duplicate bearer under both namespaces fails closed.
        return matches.Count == 1 ? matches[0] : null;
    }

    public Task AddAsync(
        RefreshTokenEntity refreshToken,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        refreshToken.TokenValue = RefreshTokenDigest.EnsureDigest(refreshToken.TokenValue);
        _dbContext.RefreshTokens.Add(refreshToken);
        return Task.CompletedTask;
    }

    public async Task<bool> TryRevokeForAppAsync(
        string tokenValue,
        string appId,
        CancellationToken cancellationToken = default)
    {
        var tokenDigest = RefreshTokenDigest.Compute(tokenValue);
        var now = DateTimeOffset.UtcNow;
        // EV-14 revokes only the named live interactive member, never its family or session.
        var affectedRows = await _dbContext.RefreshTokens
            .Where(token => token.TokenValue == tokenDigest
                && !token.IsRevoked
                && token.AppId == appId
                && token.ConsumedAt == null
                && token.ExpiresAt > now)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(token => token.IsRevoked, true), cancellationToken);
        return affectedRows == 1;
    }

    public async Task<int> RevokeFamilyAsync(
        Guid rootId,
        CancellationToken cancellationToken = default)
    {
        // EV-24: revoke exactly the family the replayed code names. The conditional update keeps
        // the first revocation fact authoritative — an already-revoked member matches nothing.
        return await _dbContext.RefreshTokens
            .Where(token => token.FamilyId == rootId
                && !token.IsRevoked)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(token => token.IsRevoked, true), cancellationToken);
    }

    public async Task<int> RevokeBySessionAsync(
        Guid identitySessionId,
        CancellationToken cancellationToken = default)
    {
        return await _dbContext.RefreshTokens
            .Where(token => token.IdentitySessionId == identitySessionId
                && !token.IsRevoked)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(token => token.IsRevoked, true), cancellationToken);
    }

    public async Task<int> RevokeByAccountAsync(
        Guid accountId,
        CancellationToken cancellationToken = default)
    {
        return await _dbContext.RefreshTokens
            .Where(token => token.AccountId == accountId
                && !token.IsRevoked)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(token => token.IsRevoked, true), cancellationToken);
    }

    public async Task<int> RevokeByApplicationAsync(
        string appId,
        CancellationToken cancellationToken = default)
    {
        return await _dbContext.RefreshTokens
            .Where(token => token.AppId == appId
                && !token.IsRevoked)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(token => token.IsRevoked, true), cancellationToken);
    }

    /// <summary>
    /// Same lock discipline as <see cref="IdentitySessionRepository.LockByIdAsync"/>: the
    /// ambient-transaction guard, the cleared change tracker, PostgreSQL <c>FOR UPDATE</c>
    /// versus the SQLite plain read inside the caller's transaction (<c>Persistence.md</c> lock
    /// order — session first, then the family root, then the presented member).
    /// </summary>
    public async Task<RefreshTokenEntity?> LockByIdAsync(
        Guid id,
        CancellationToken cancellationToken = default)
    {
        if (_dbContext.Database.CurrentTransaction is null)
        {
            throw new InvalidOperationException(
                "Locking a refresh token requires a caller-owned ambient transaction; none is active.");
        }

        _dbContext.ChangeTracker.Clear();

        if (string.Equals(
                _dbContext.Database.ProviderName,
                SqliteProviderName,
                StringComparison.Ordinal))
        {
            return await _dbContext.RefreshTokens
                .FirstOrDefaultAsync(token => token.Id == id, cancellationToken);
        }

        var rows = await _dbContext.RefreshTokens
            .FromSqlInterpolated(
                $"SELECT * FROM refresh_tokens WHERE id = {id} FOR UPDATE")
            .ToListAsync(cancellationToken);

        return rows.FirstOrDefault();
    }

    public Task<RefreshTokenEntity?> GetByIdAsync(
        Guid id,
        CancellationToken cancellationToken = default) =>
        _dbContext.RefreshTokens
            .AsNoTracking()
            .FirstOrDefaultAsync(token => token.Id == id, cancellationToken);

    public async Task<bool> TryConsumeInteractiveAsync(
        Guid memberId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        // EV-29: the conditional consumption is the single point the one-child invariant is
        // enforced against concurrency and implementation drift — an already consumed or revoked
        // member matches nothing, so only one rotation of the same member can ever succeed here.
        var affectedRows = await _dbContext.RefreshTokens
            .Where(token => token.Id == memberId
                && !token.IsRevoked
                && token.ConsumedAt == null)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(token => token.ConsumedAt, now), cancellationToken);
        return affectedRows == 1;
    }

    public async Task<int> RevokeLiveDescendantsAsync(
        Guid familyId,
        Guid memberId,
        CancellationToken cancellationToken = default)
    {
        // EV-31: walk the parent chain down from the presented member — through links that may
        // already be consumed or revoked — revoking each still-live descendant (unconsumed and
        // unrevoked) by a conditional update so the first revocation fact stays authoritative.
        // Ancestors and sibling families are structurally out of reach, and a consumed member
        // keeps its committed consumption fact without a revocation mark. The chain is bounded
        // by the family's membership.
        var revoked = 0;
        var frontier = new List<Guid> { memberId };
        while (frontier.Count > 0)
        {
            var children = await _dbContext.RefreshTokens
                .Where(token => token.FamilyId == familyId
                    && token.ParentId != null
                    && frontier.Contains(token.ParentId.Value))
                .Select(token => token.Id)
                .ToListAsync(cancellationToken);
            if (children.Count == 0)
            {
                break;
            }

            revoked += await _dbContext.RefreshTokens
                .Where(token => children.Contains(token.Id)
                    && !token.IsRevoked
                    && token.ConsumedAt == null)
                .ExecuteUpdateAsync(setters => setters
                    .SetProperty(token => token.IsRevoked, true), cancellationToken);
            frontier = children;
        }

        return revoked;
    }

    public async Task<int> RemoveInteractiveFamiliesAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        var total = 0;
        for (var batch = 0; batch < IdentityConstants.CleanupMaxBatchesPerRound; batch++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var executionStrategy = _dbContext.Database.CreateExecutionStrategy();
            var deleted = await executionStrategy.ExecuteAsync(async operationCancellationToken =>
            {
                await using var transaction = await _dbContext.Database.BeginTransactionAsync(
                    operationCancellationToken);

                // A family is removable only when every member is past the family deadline (all
                // members copy the root's expires_at) and no authorization code still links the root:
                // a retained code keeps its replay evidence resolvable (SC-18), and the code cleanup
                // segment runs before this one in the same cleanup round. The candidate set is
                // bounded before materializing ids: only expired rows can name a removable family
                // and at most one cleanup batch of family ids (not rows) is read per statement,
                // so a batch can delete more than CleanupBatchSize rows when families have
                // multiple members.
                var familyIds = await _dbContext.RefreshTokens
                    .Where(token => token.ExpiresAt <= now)
                    .GroupBy(token => token.FamilyId)
                    .Where(group => group.Max(member => member.ExpiresAt) <= now
                        && !_dbContext.AuthorizationCodes.Any(
                            code => code.RefreshFamilyId == group.Key))
                    .Select(group => group.Key)
                    .OrderBy(familyId => familyId)
                    .Take(IdentityConstants.CleanupBatchSize)
                    .ToListAsync(operationCancellationToken);
                if (familyIds.Count == 0)
                {
                    await transaction.CommitAsync(operationCancellationToken);
                    return 0;
                }

                // Child-first (PS-06): under the restrictive family_id/parent_id self-references a
                // single-statement whole-family delete fails on SQLite, so children go before roots
                // in two statements inside one unit.
                var deletedChildren = await _dbContext.RefreshTokens
                    .Where(token => familyIds.Contains(token.FamilyId)
                        && token.ParentId != null)
                    .ExecuteDeleteAsync(operationCancellationToken);
                var deletedRoots = await _dbContext.RefreshTokens
                    .Where(token => familyIds.Contains(token.FamilyId)
                        && token.ParentId == null)
                    .ExecuteDeleteAsync(operationCancellationToken);

                await transaction.CommitAsync(operationCancellationToken);
                return deletedChildren + deletedRoots;
            }, cancellationToken);

            total += deleted;
            if (deleted == 0)
            {
                break;
            }
        }

        return total;
    }
}
