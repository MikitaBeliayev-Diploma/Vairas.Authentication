namespace Vairas.Authentication.Configuration;

/// <summary>Password hashing, attempt limits per account, the signing keys and the services that issue tokens.</summary>
public static class CredentialServicesConfiguration
{
    public static IServiceCollection AddCredentialServices(this IServiceCollection services)
    {
        services.AddSingleton<IPasswordHasher, PasswordHasher>();
        services.AddSingleton<IAccountThrottle, AccountThrottle>();
        services.AddSingleton<SigningKeys>();
        services.AddSingleton<TokenService>();
        services.AddSingleton<IUserTokenIssuer>(provider => provider.GetRequiredService<TokenService>());
        services.AddSingleton<IWorkloadTokenService>(provider => provider.GetRequiredService<TokenService>());
        services.AddSingleton<SubjectTokenReader>();
        services.AddScoped<TokenExchange>();
        return services;
    }
}
