namespace Vairas.Authentication.Persistence.DataAccess;

/// <summary>Creates the context for the EF Core command-line tools.</summary>
public sealed class AuthDbContextFactory : IDesignTimeDbContextFactory<AuthDbContext>
{
    public AuthDbContext CreateDbContext(string[] args)
    {
        var connection = Environment.GetEnvironmentVariable("VAIRAS_MIGRATION_CONNECTION")
            ?? "Host=localhost;Database=vairas_authentication;Username=v_authentication_migration";
        var options = new DbContextOptionsBuilder<AuthDbContext>();
        options.UseNpgsql(connection);
        return new(options.Options);
    }
}
