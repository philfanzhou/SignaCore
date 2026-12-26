using Microsoft.EntityFrameworkCore;
using SignaCore.Database;
using SignaCore.Domain.Models;

namespace SignaCore.Domain.Services;

public class UserQueryService : IUserQueryService
{
    private readonly IdentityDbContext _dbContext;

    public UserQueryService(IdentityDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<(List<UserListItemResponse> Users, int Total)> SearchUsersAsync(
        string? username,
        string? phone,
        int page,
        int pageSize,
        CancellationToken cancellationToken = default)
    {
        var searchTerm = string.IsNullOrWhiteSpace(username)
            ? null
            : IdentityValueNormalizer.Normalize(username.Trim());
        var phoneTerm = phone?.Trim();
        var smsProviderName =
            IdentityValueNormalizer.Normalize(IdentityConstants.AuthMethodSms);

        var query = _dbContext.Accounts
            .AsNoTracking()
            .Where(account =>
                (string.IsNullOrWhiteSpace(searchTerm) ||
                 _dbContext.PasswordCredentials.Any(credential =>
                     credential.AccountId == account.Id &&
                     EF.Functions.Like(
                         credential.UsernameNormalized ?? string.Empty,
                         $"%{searchTerm}%")) ||
                 _dbContext.LdapCredentials.Any(credential =>
                     credential.AccountId == account.Id &&
                     (EF.Functions.Like(
                          credential.UserPrincipalNameNormalized,
                          $"%{searchTerm}%") ||
                      EF.Functions.Like(
                          credential.SamAccountNameNormalized,
                          $"%{searchTerm}%"))) ||
                 EF.Functions.Like(
                     account.NicknameNormalized ?? string.Empty,
                     $"%{searchTerm}%") ||
                 EF.Functions.Like(
                     account.RemarkNormalized ?? string.Empty,
                     $"%{searchTerm}%")) &&
                (string.IsNullOrWhiteSpace(phoneTerm) ||
                 _dbContext.UserLogins.Any(login =>
                     login.AccountId == account.Id &&
                     login.ProviderNameNormalized == smsProviderName &&
                     EF.Functions.Like(login.ProviderUserId, $"%{phoneTerm}%"))));

        var total = await query.CountAsync(cancellationToken);
        var users = await ProjectUsersAsync(query, page, pageSize, cancellationToken);

        return (users, total);
    }

    public async Task<List<UserListItemResponse>> GetUsersByIdsAsync(
        List<string> userIds,
        CancellationToken cancellationToken = default)
    {
        var orderedUserIds = userIds
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var parsedUserIds = orderedUserIds
            .Select(id => Guid.TryParse(id, out var parsedId) ? parsedId : (Guid?)null)
            .Where(id => id.HasValue)
            .Select(id => id!.Value)
            .ToList();

        if (parsedUserIds.Count == 0)
        {
            return new List<UserListItemResponse>();
        }

        var query = _dbContext.Accounts
            .AsNoTracking()
            .Where(account => parsedUserIds.Contains(account.Id));

        var users = await ProjectUsersAsync(
            query,
            page: 1,
            pageSize: parsedUserIds.Count,
            cancellationToken);
        var userMap = users.ToDictionary(item => item.UserId, StringComparer.OrdinalIgnoreCase);

        var orderedUsers = orderedUserIds
            .Where(userMap.ContainsKey)
            .Select(id => userMap[id])
            .ToList();

        return orderedUsers;
    }

    private async Task<List<UserListItemResponse>> ProjectUsersAsync(
        IQueryable<Database.Entity.AccountEntity> query,
        int page,
        int pageSize,
        CancellationToken cancellationToken)
    {
        // Select the canonical identifier for each provider in the page query. This keeps all
        // identifiers in one database snapshot and avoids loading full account or credential rows.
        var sms = IdentityValueNormalizer.Normalize(IdentityConstants.AuthMethodSms);
        var pagedAccounts = await query
            .OrderByDescending(account => account.CreatedAt)
            .ThenBy(account => account.Id)
            .Skip(new PageRequest(page, pageSize).Skip)
            .Take(pageSize)
            .Select(account => new
            {
                account.Id,
                account.Nickname,
                account.Remark,
                account.IsActive,
                account.CreatedAt,
                Username = _dbContext.PasswordCredentials.Where(c => c.AccountId == account.Id)
                    .OrderBy(c => c.CreatedAt).ThenBy(c => c.Id)
                    .Select(c => c.Username).FirstOrDefault(),
                Phone = _dbContext.UserLogins.Where(l => l.AccountId == account.Id && l.ProviderNameNormalized == sms)
                    .OrderBy(l => l.Id).Select(l => l.ProviderUserId).FirstOrDefault(),
                Ldap = _dbContext.LdapCredentials.Where(c => c.AccountId == account.Id)
                    .OrderBy(c => c.CreatedAt).ThenBy(c => c.Id)
                    .Select(c => c.UserPrincipalName).FirstOrDefault()
            })
            .ToListAsync(cancellationToken);

        return pagedAccounts.Select(account =>
        {
            var username = account.Username;
            var phone = account.Phone;
            var ldapUser = account.Ldap;
            var name = username ?? ldapUser ?? phone ?? string.Empty;
            var displayName = !string.IsNullOrWhiteSpace(account.Nickname)
                ? account.Nickname
                : (!string.IsNullOrWhiteSpace(username)
                    ? username
                    : (!string.IsNullOrWhiteSpace(ldapUser)
                        ? ldapUser
                        : (!string.IsNullOrWhiteSpace(phone) ? phone : account.Id.ToString()[..8])));
            return new UserListItemResponse(
                account.Id.ToString(),
                name,
                phone ?? string.Empty,
                account.IsActive,
                account.Remark ?? string.Empty,
                account.Nickname,
                account.CreatedAt.ToUnixTimeSeconds(),
                displayName,
                username is not null);
        })
            .ToList();
    }
}
