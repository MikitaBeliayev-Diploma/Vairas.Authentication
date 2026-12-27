namespace Vairas.Authentication;

public static class DependencyInjection
{
    /// <summary>
    /// Registers everything that belongs to the HTTP host: options, serialization, the OpenAPI document, error
    /// handling, token and password services, secret protection, the identity provider client, mail delivery,
    /// authentication and authorization, CORS, rate limiting, health checks and telemetry. Each concern keeps its
    /// own *Configuration class in <c>Configuration/</c>.
    /// </summary>
    public static IServiceCollection AddApi(this IServiceCollection services, IConfiguration configuration)
    {
        return services
            .AddAuthenticationOptions(configuration)
            .AddJsonSerialization()
            .AddOpenApiDocument()
            .AddExceptionHandling()
            .AddCredentialServices()
            .AddSecretProtection()
            .AddIdentityProviderHttpClients()
            .AddChallengeDelivery()
            .AddBearerAuthentication()
            .AddWorkloadAuthorization()
            .AddBrowserCors()
            .AddTrustedProxies()
            .AddPerAddressRateLimiting()
            .AddServiceHealthChecks()
            .AddServiceTelemetry(configuration);
    }
}
