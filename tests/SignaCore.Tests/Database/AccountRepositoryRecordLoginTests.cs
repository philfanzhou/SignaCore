using Microsoft.EntityFrameworkCore;
using SignaCore.Database.Entity;
using SignaCore.Database.Repositories;
using SignaCore.Domain.Services;
using SignaCore.Tests.TestSupport;
using Xunit;

namespace SignaCore.Tests.Database;

public class AccountRepositoryRecordLoginTests
{
    [Fact]
    public async Task UpdateAsync_IncrementsAtomicallyAndLeavesNoPendingStaleUpdate()
    {
        await using var database = await SqliteTestDatabase.CreateAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        var account = new AccountEntity
        {
            Id = Guid.NewGuid(),
            IsActive = true,
            CreatedAt = DateTimeOffset.UtcNow,
            TotalLoginCount = 4
        };
        database.Context.Accounts.Add(account);
        await database.Context.SaveChangesAsync(cancellationToken);
        var service = new AccountLoginInfoService(new AccountRepository(database.Context));

        await service.UpdateAsync(account, "203.0.113.5", "Password", cancellationToken);
        await service.UpdateAsync(account, "203.0.113.6", "Password", cancellationToken);

        Assert.Equal(6, account.TotalLoginCount);
        Assert.False(database.Context.ChangeTracker.HasChanges());
        database.Context.ChangeTracker.Clear();
        var stored = await database.Context.Accounts
            .AsNoTracking()
            .SingleAsync(candidate => candidate.Id == account.Id, cancellationToken);
        Assert.Equal(6, stored.TotalLoginCount);
        Assert.Equal("203.0.113.6", stored.LastLoginIp);
        Assert.Equal("Password", stored.LastLoginMethod);
        Assert.NotNull(stored.LastLoginAt);
    }

    [Fact]
    public async Task UpdateAsync_DoesNotOverwriteAConcurrentIncrementWithAStaleCount()
    {
        await using var database = await SqliteTestDatabase.CreateSharedAsync();
        var cancellationToken = TestContext.Current.CancellationToken;
        Guid accountId;
        await using (var setup = database.CreateContext())
        {
            var seeded = new AccountEntity
            {
                Id = Guid.NewGuid(),
                IsActive = true,
                CreatedAt = DateTimeOffset.UtcNow,
                TotalLoginCount = 0
            };
            setup.Accounts.Add(seeded);
            await setup.SaveChangesAsync(cancellationToken);
            accountId = seeded.Id;
        }

        await using var staleContext = database.CreateContext();
        var staleAccount = await staleContext.Accounts
            .SingleAsync(candidate => candidate.Id == accountId, cancellationToken);
        await using (var concurrentContext = database.CreateContext())
        {
            var concurrentAccount = await concurrentContext.Accounts
                .SingleAsync(candidate => candidate.Id == accountId, cancellationToken);
            await new AccountLoginInfoService(new AccountRepository(concurrentContext))
                .UpdateAsync(concurrentAccount, "203.0.113.20", "Password", cancellationToken);
        }

        await new AccountLoginInfoService(new AccountRepository(staleContext))
            .UpdateAsync(staleAccount, "203.0.113.21", "Password", cancellationToken);
        Assert.False(staleContext.ChangeTracker.HasChanges());
        await staleContext.SaveChangesAsync(cancellationToken);

        await using var verification = database.CreateContext();
        var stored = await verification.Accounts
            .AsNoTracking()
            .SingleAsync(candidate => candidate.Id == accountId, cancellationToken);
        Assert.Equal(2, stored.TotalLoginCount);
        Assert.Equal("203.0.113.21", stored.LastLoginIp);
    }
}
