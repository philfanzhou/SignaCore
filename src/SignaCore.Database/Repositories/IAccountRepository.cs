using SignaCore.Database.Entity;

namespace SignaCore.Database.Repositories;

public interface IAccountRepository
{
    Task<AccountEntity?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default);
    Task<AccountEntity?> GetByPasswordCredentialUsernameAsync(
        string username,
        CancellationToken cancellationToken = default);
    Task AddAsync(AccountEntity account, CancellationToken cancellationToken = default);
    Task UpdateAsync(AccountEntity account, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically increments <c>total_login_count</c> and sets the last-login columns in one SQL
    /// update, so concurrent logins cannot lose increments through a read-modify-write. Any tracked
    /// account instance is refreshed in memory without being marked modified.
    /// </summary>
    Task<int> RecordLoginAsync(
        AccountEntity account,
        DateTimeOffset loginAt,
        string? clientIp,
        string authMethod,
        CancellationToken cancellationToken = default);
}
