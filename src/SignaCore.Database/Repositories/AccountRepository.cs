using Microsoft.EntityFrameworkCore;
using SignaCore.Database.Entity;

namespace SignaCore.Database.Repositories;

public class AccountRepository : IAccountRepository
{
    private readonly IdentityDbContext _dbContext;

    public AccountRepository(IdentityDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<AccountEntity?> GetByIdAsync(
        Guid id,
        CancellationToken cancellationToken = default)
    {
        return await _dbContext.Accounts.FirstOrDefaultAsync(
            a => a.Id == id,
            cancellationToken);
    }

    public async Task<AccountEntity?> GetByPasswordCredentialUsernameAsync(
        string username,
        CancellationToken cancellationToken = default)
    {
        var normalizedUsername = IdentityValueNormalizer.Normalize(username);
        return await _dbContext.PasswordCredentials
            .Where(c => c.UsernameNormalized == normalizedUsername)
            .Join(_dbContext.Accounts, c => c.AccountId, a => a.Id, (_, a) => a)
            .FirstOrDefaultAsync(cancellationToken);
    }

    public Task AddAsync(
        AccountEntity account,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _dbContext.Accounts.Add(account);
        return Task.CompletedTask;
    }

    public Task UpdateAsync(
        AccountEntity account,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _dbContext.Accounts.Update(account);
        return Task.CompletedTask;
    }

    public async Task<int> RecordLoginAsync(
        AccountEntity account,
        DateTimeOffset loginAt,
        string? clientIp,
        string authMethod,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var updated = await _dbContext.Accounts
            .Where(candidate => candidate.Id == account.Id)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(candidate => candidate.LastLoginAt, loginAt)
                .SetProperty(candidate => candidate.LastLoginIp, clientIp)
                .SetProperty(candidate => candidate.LastLoginMethod, authMethod)
                .SetProperty(candidate => candidate.TotalLoginCount, candidate => candidate.TotalLoginCount + 1),
                cancellationToken);

        // Keep a tracked account in memory in step with the committed SQL values without turning
        // the login-info columns into a pending UPDATE that could write back a stale count. The
        // caller already incremented its own instance in memory, so the tracked copy is only
        // copied when it is a different instance, and the login columns are marked clean.
        var tracked = _dbContext.ChangeTracker.Entries<AccountEntity>()
            .FirstOrDefault(entry => entry.Entity.Id == account.Id);
        if (tracked is not null)
        {
            if (!ReferenceEquals(tracked.Entity, account))
            {
                tracked.Entity.LastLoginAt = loginAt;
                tracked.Entity.LastLoginIp = clientIp;
                tracked.Entity.LastLoginMethod = authMethod;
                tracked.Entity.TotalLoginCount = account.TotalLoginCount;
            }

            // Align each original value with the written value, then mark the column unmodified:
            // the in-memory account keeps the new login fields, while a later SaveChanges emits
            // no second UPDATE that could overwrite a concurrent increment with a stale count.
            var loginAtProperty = tracked.Property(candidate => candidate.LastLoginAt);
            loginAtProperty.OriginalValue = tracked.Entity.LastLoginAt;
            loginAtProperty.IsModified = false;
            var loginIpProperty = tracked.Property(candidate => candidate.LastLoginIp);
            loginIpProperty.OriginalValue = tracked.Entity.LastLoginIp;
            loginIpProperty.IsModified = false;
            var loginMethodProperty = tracked.Property(candidate => candidate.LastLoginMethod);
            loginMethodProperty.OriginalValue = tracked.Entity.LastLoginMethod;
            loginMethodProperty.IsModified = false;
            var loginCountProperty = tracked.Property(candidate => candidate.TotalLoginCount);
            loginCountProperty.OriginalValue = tracked.Entity.TotalLoginCount;
            loginCountProperty.IsModified = false;
        }

        return updated;
    }
}
