using Microsoft.EntityFrameworkCore;
using SignaCore.Database.Entity;

namespace SignaCore.Database.Repositories;

public class LoginHistoryRepository : ILoginHistoryRepository
{
    private readonly IdentityDbContext _dbContext;

    public LoginHistoryRepository(IdentityDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    public Task AddAsync(
        LoginHistoryEntity loginHistory,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _dbContext.LoginHistories.Add(loginHistory);
        return Task.CompletedTask;
    }

    public async Task<List<LoginHistoryEntity>> GetByAccountIdAsync(
        Guid accountId,
        int pageSize,
        int skip,
        CancellationToken cancellationToken = default)
    {
        return await _dbContext.LoginHistories
            .Where(h => h.AccountId == accountId)
            .OrderByDescending(h => h.CreatedAt)
            .Skip(skip)
            .Take(pageSize)
            .ToListAsync(cancellationToken);
    }

    public async Task<int> CountByAccountIdAsync(
        Guid accountId,
        CancellationToken cancellationToken = default)
    {
        return await _dbContext.LoginHistories
            .Where(h => h.AccountId == accountId)
            .CountAsync(cancellationToken);
    }

    public async Task<int> RemoveOlderThanAsync(
        DateTimeOffset cutoff,
        CancellationToken cancellationToken = default)
    {
        // Keyset-batched deletion: each batch deletes at most CleanupBatchSize rows in its own
        // short statement, and one call runs at most CleanupMaxBatchesPerRound batches. The first
        // cleanup after a long deployment therefore never opens a multi-million-row transaction.
        var total = 0;
        DateTimeOffset? cursor = null;
        for (var batch = 0; batch < IdentityConstants.CleanupMaxBatchesPerRound; batch++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var query = _dbContext.LoginHistories
                .AsNoTracking()
                .Where(history => history.CreatedAt < cutoff);
            if (cursor.HasValue)
            {
                var cursorValue = cursor.Value;
                query = query.Where(history => history.CreatedAt >= cursorValue);
            }

            var batchRows = await query
                .OrderBy(history => history.CreatedAt)
                .Select(history => new { history.Id, history.CreatedAt })
                .Take(IdentityConstants.CleanupBatchSize)
                .ToListAsync(cancellationToken);
            if (batchRows.Count == 0)
            {
                break;
            }

            var ids = batchRows.Select(row => row.Id).ToList();
            total += await _dbContext.LoginHistories
                .Where(history => ids.Contains(history.Id))
                .ExecuteDeleteAsync(cancellationToken);
            cursor = batchRows[^1].CreatedAt;
            if (batchRows.Count < IdentityConstants.CleanupBatchSize)
            {
                break;
            }
        }

        return total;
    }
}
