namespace Vairas.Authentication.Tests.Infrastructure;

/// <summary>
/// The service under test with its own registrations. Only the edges are replaced: the database is the test
/// database and the external identity provider is <see cref="OidcProviderHandler"/>.
/// </summary>
public sealed class TestApiFactory(string connection, Dictionary<string, string?> settings, OidcProviderHandler oidc)
    : WebApplicationFactory<Program>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseContentRoot(Path.Combine(TestEnvironment.Root, "Vairas.Authentication"));
        // Program.cs reads the connection string before the host is built, so it is given as a host setting.
        builder.UseSetting("ConnectionStrings:" + ConfigurationConstants.ConnectionStringName, connection);
        builder.ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(settings));
        builder.ConfigureLogging(logging => logging.ClearProviders());
        builder.ConfigureTestServices(services =>
            services
                .AddHttpClient(IntegrationConstants.OidcClientName)
                .ConfigurePrimaryHttpMessageHandler(() => oidc)
                // The one handler serves the whole run; the client factory must not retire and dispose it.
                .SetHandlerLifetime(Timeout.InfiniteTimeSpan)
        );
    }
}
