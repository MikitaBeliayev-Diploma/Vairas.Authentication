namespace Vairas.Authentication.Configuration;

public static class HttpClientsConfiguration
{
    /// <summary>
    /// The provider client is a named one: <see cref="OidcProvider"/> lives as long as the application because
    /// it caches the providers' metadata, so it takes clients from the factory when it needs them. Redirects are
    /// not followed: every address a provider is called at is checked first.
    /// </summary>
    public static IServiceCollection AddIdentityProviderHttpClients(this IServiceCollection services)
    {
        services.AddSingleton<IOidcProvider, OidcProvider>();
        services
            .AddHttpClient(IntegrationConstants.OidcClientName, client =>
                client.Timeout = IntegrationConstants.OidcTimeout
            )
            .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
        return services;
    }
}
