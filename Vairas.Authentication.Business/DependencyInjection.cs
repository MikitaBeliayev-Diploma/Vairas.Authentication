namespace Vairas.Authentication.Business;

public static class DependencyInjection
{
    /// <summary>Registers the business services and the clock.</summary>
    public static IServiceCollection AddBusiness(this IServiceCollection services)
    {
        services.AddSingleton(TimeProvider.System);
        services.AddScoped<ISessionLifecycleService, SessionLifecycleService>();
        services.AddScoped<IChallengeIssuanceService, ChallengeIssuanceService>();
        services.AddScoped<IAuthenticationService, AuthenticationService>();
        services.AddScoped<IAccountChallengeService, AccountChallengeService>();
        services.AddScoped<IOidcSignInService, OidcSignInService>();
        services.AddScoped<IChallengeDeliveryService, ChallengeDeliveryService>();
        services.AddScoped<IVerifiedEmailService, VerifiedEmailService>();
        return services;
    }
}
