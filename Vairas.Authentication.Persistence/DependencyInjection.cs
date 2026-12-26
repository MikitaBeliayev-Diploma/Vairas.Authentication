namespace Vairas.Authentication.Persistence;

public static class DependencyInjection
{
    /// <summary>Registers the database context, the repositories and the unit of work.</summary>
    public static IServiceCollection AddPersistence(this IServiceCollection services, string connectionString)
    {
        services.AddDbContext<AuthDbContext>(options => options.UseNpgsql(connectionString));
        services.AddScoped<IIdentityRepository, IdentityRepository>();
        services.AddScoped<ISessionRepository, SessionRepository>();
        services.AddScoped<IAccountChallengeRepository, AccountChallengeRepository>();
        services.AddScoped<IDeliveryQueueRepository, DeliveryQueueRepository>();
        services.AddScoped<IOidcRequestRepository, OidcRequestRepository>();
        services.AddScoped<IAuthOperationRepository, AuthOperationRepository>();
        services.AddScoped<ISecurityEventRepository, SecurityEventRepository>();
        services.AddScoped<IUnitOfWork, UnitOfWork>();
        return services;
    }
}
