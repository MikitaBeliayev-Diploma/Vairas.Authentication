namespace Vairas.Authentication.Tests.Infrastructure;

/// <summary>
/// A database for the run, in Docker by default or in an explicitly supplied disposable test cluster. It is
/// prepared as in deployment: an owner role that migrates and a runtime role with the published grants only.
/// </summary>
public sealed class TestDatabase : IAsyncDisposable
{
    private PostgreSqlContainer? container;
    private string admin = "";
    private string database = "";
    private string ownerRole = "";
    private string runtimeRole = "";
    private readonly List<string> siblingDatabases = [];

    public string OwnerConnection { get; private set; } = "";
    public string RuntimeConnection { get; private set; } = "";
    public string OwnerRole => ownerRole;
    public string RuntimeRole => runtimeRole;

    public async Task StartAsync()
    {
        admin = Environment.GetEnvironmentVariable("VAIRAS_TEST_ADMIN_CONNECTION") ?? "";
        if (admin.Length == 0)
        {
            container = new PostgreSqlBuilder("postgres:17").WithPassword(OpaqueSecret.Generate()).Build();
            await container.StartAsync();
            admin = container.GetConnectionString();
        }

        var suffix = Guid.NewGuid().ToString("N");
        database = "auth_test_" + suffix;
        ownerRole = "auth_owner_" + suffix;
        runtimeRole = "auth_runtime_" + suffix;
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        await ExecuteAsync(
            admin,
            $"CREATE ROLE {ownerRole} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; CREATE ROLE {runtimeRole} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;"
        );
        await ExecuteAsync(admin, $"CREATE DATABASE {database} OWNER {ownerRole}");
        OwnerConnection = new NpgsqlConnectionStringBuilder(admin)
        {
            Database = database,
            Username = ownerRole,
            Password = password,
        }.ConnectionString;
        RuntimeConnection = new NpgsqlConnectionStringBuilder(admin)
        {
            Database = database,
            Username = runtimeRole,
            Password = password,
        }.ConnectionString;
        var prepare = await File.ReadAllTextAsync(Path.Combine(TestEnvironment.Root, "database", "prepare-schema.sql"));
        await ExecuteAsync(
            new NpgsqlConnectionStringBuilder(admin) { Database = database }.ConnectionString,
            prepare.Replace("v_authentication_migration", ownerRole)
        );
    }

    /// <summary>The published grant script, with the role names of this run.</summary>
    public async Task<string> ReadRuntimeGrantsAsync()
    {
        var grants = await File.ReadAllTextAsync(Path.Combine(TestEnvironment.Root, "database", "runtime-grants.sql"));
        return grants.Replace("v_authentication_runtime", runtimeRole).Replace("v_authentication_migration", ownerRole);
    }

    public async Task ApplyRuntimeGrantsAsync()
    {
        await ExecuteAsync(OwnerConnection, await ReadRuntimeGrantsAsync());
    }

    public static async Task ExecuteAsync(string connection, string sql)
    {
        await using var db = new NpgsqlConnection(connection);
        await db.OpenAsync();
        await using var command = new NpgsqlCommand(sql, db);
        await command.ExecuteNonQueryAsync();
    }

    /// <summary>Another empty database in the same cluster, owned by the same roles.</summary>
    public async Task<(string Owner, string Runtime)> CreateSiblingDatabaseAsync()
    {
        var name = "um_test_" + Guid.NewGuid().ToString("N");
        await ExecuteAsync(admin, $"CREATE DATABASE {name} OWNER {ownerRole}");
        siblingDatabases.Add(name);
        return (
            new NpgsqlConnectionStringBuilder(OwnerConnection) { Database = name }.ConnectionString,
            new NpgsqlConnectionStringBuilder(RuntimeConnection) { Database = name }.ConnectionString
        );
    }

    public async Task PrepareSiblingDatabaseAsync(string ownerConnection)
    {
        var prepare = await File.ReadAllTextAsync(
            Path.Combine(TestEnvironment.Root, "../Vairas.UserManagement/database/prepare-schema.sql")
        );
        var databaseName = new NpgsqlConnectionStringBuilder(ownerConnection).Database;
        await ExecuteAsync(
            new NpgsqlConnectionStringBuilder(admin) { Database = databaseName }.ConnectionString,
            prepare.Replace("v_user_management_migration", ownerRole)
        );
    }

    public async Task GrantSiblingRuntimeAsync(string ownerConnection)
    {
        var grants = await File.ReadAllTextAsync(
            Path.Combine(TestEnvironment.Root, "../Vairas.UserManagement/database/database-roles.sql")
        );
        await ExecuteAsync(
            ownerConnection,
            grants.Replace("v_user_management_runtime", runtimeRole).Replace("v_user_management_migration", ownerRole)
        );
    }

    public async ValueTask DisposeAsync()
    {
        NpgsqlConnection.ClearAllPools();
        if (admin.Length != 0 && database.Length != 0)
        {
            foreach (var sibling in siblingDatabases)
            {
                await ExecuteAsync(admin, $"DROP DATABASE IF EXISTS {sibling} WITH (FORCE)");
            }

            await ExecuteAsync(admin, $"DROP DATABASE IF EXISTS {database} WITH (FORCE)");
            await ExecuteAsync(admin, $"DROP ROLE IF EXISTS {runtimeRole}; DROP ROLE IF EXISTS {ownerRole};");
        }

        if (container is not null)
        {
            await container.DisposeAsync();
        }
    }
}
