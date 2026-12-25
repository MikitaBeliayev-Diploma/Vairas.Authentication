namespace Vairas.Authentication.Configuration;

public static class HealthChecksConfiguration
{
    private const string DatabaseCheckName = "database";
    private const string KeyMaterialCheckName = "key-material";
    private const string ReadyTag = "ready";

    public static IServiceCollection AddServiceHealthChecks(this IServiceCollection services)
    {
        services
            .AddHealthChecks()
            .AddDbContextCheck<AuthDbContext>(
                DatabaseCheckName,
                tags: [ReadyTag],
                customTestQuery: CanReadEveryTableAsync
            )
            .AddCheck<KeyMaterialHealthCheck>(KeyMaterialCheckName, tags: [ReadyTag]);
        return services;
    }

    /// <summary>
    /// Ready means the migrations are applied and the service may read its tables, not only that a connection
    /// opens. The results are not used: a missing table or a lost grant makes the query throw.
    /// </summary>
    private static async Task<bool> CanReadEveryTableAsync(AuthDbContext db, CancellationToken ct)
    {
        await db.Identities.AnyAsync(ct);
        await db.PasswordCredentials.AnyAsync(ct);
        await db.ExternalIdentities.AnyAsync(ct);
        await db.Sessions.AnyAsync(ct);
        await db.RefreshTokens.AnyAsync(ct);
        await db.Challenges.AnyAsync(ct);
        await db.Deliveries.AnyAsync(ct);
        await db.OidcRequests.AnyAsync(ct);
        await db.Operations.AnyAsync(ct);
        await db.SecurityEvents.AnyAsync(ct);
        return true;
    }

    public static WebApplication MapServiceHealthChecks(this WebApplication app)
    {
        app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false });
        app.MapHealthChecks(
            "/health/ready",
            new HealthCheckOptions { Predicate = check => check.Tags.Contains(ReadyTag) }
        );
        return app;
    }
}
