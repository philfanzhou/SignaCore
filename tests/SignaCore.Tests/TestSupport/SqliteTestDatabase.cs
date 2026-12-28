using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using SignaCore.Database;
using Xunit;

namespace SignaCore.Tests.TestSupport;

/// <summary>
/// A minimal SQLite database for repository tests. <see cref="CreateAsync"/> keeps one in-memory
/// connection; <see cref="CreateSharedAsync"/> opens a shared-cache in-memory database so multiple
/// contexts can represent separate request scopes.
/// </summary>
internal sealed class SqliteTestDatabase : IAsyncDisposable
{
    private readonly SqliteConnection _keepAlive;
    private readonly string? _connectionString;

    private SqliteTestDatabase(SqliteConnection keepAlive, string? connectionString, IdentityDbContext context)
    {
        _keepAlive = keepAlive;
        _connectionString = connectionString;
        Context = context;
    }

    public IdentityDbContext Context { get; }

    public static async Task<SqliteTestDatabase> CreateAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(cancellationToken);
        var options = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseSqlite(connection)
            .Options;
        var context = new IdentityDbContext(options);
        await context.Database.EnsureCreatedAsync(cancellationToken);
        return new SqliteTestDatabase(connection, connectionString: null, context);
    }

    public static async Task<SqliteTestDatabase> CreateSharedAsync()
    {
        var cancellationToken = TestContext.Current.CancellationToken;
        var connectionString = $"Data Source=perf-{Guid.NewGuid():N};Mode=Memory;Cache=Shared";
        var keepAlive = new SqliteConnection(connectionString);
        await keepAlive.OpenAsync(cancellationToken);
        var options = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseSqlite(connectionString)
            .Options;
        var context = new IdentityDbContext(options);
        await context.Database.EnsureCreatedAsync(cancellationToken);
        return new SqliteTestDatabase(keepAlive, connectionString, context);
    }

    public IdentityDbContext CreateContext()
    {
        if (_connectionString is null)
        {
            throw new InvalidOperationException("CreateContext requires a shared database.");
        }

        return new IdentityDbContext(
            new DbContextOptionsBuilder<IdentityDbContext>()
                .UseSqlite(_connectionString)
                .Options);
    }

    public async ValueTask DisposeAsync()
    {
        await Context.DisposeAsync();
        await _keepAlive.DisposeAsync();
    }
}
