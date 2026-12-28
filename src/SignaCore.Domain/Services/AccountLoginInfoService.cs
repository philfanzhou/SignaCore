using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;

namespace SignaCore.Domain.Services;

public class AccountLoginInfoService : IAccountLoginInfoService
{
    private readonly IAccountRepository _accountRepository;

    public AccountLoginInfoService(IAccountRepository accountRepository)
    {
        _accountRepository = accountRepository;
    }

    public async Task UpdateAsync(AccountEntity account, string? clientIp, string authMethod, CancellationToken cancellationToken = default)
    {
        var loginAt = DateTimeOffset.UtcNow;
        account.LastLoginAt = loginAt;
        account.LastLoginIp = clientIp;
        account.LastLoginMethod = authMethod;
        account.TotalLoginCount++;

        // One atomic SQL update: the counter increment is evaluated by the database, so concurrent
        // logins cannot overwrite each other's increment with a stale in-memory value.
        await _accountRepository.RecordLoginAsync(
            account,
            loginAt,
            clientIp,
            authMethod,
            cancellationToken);
    }
}
