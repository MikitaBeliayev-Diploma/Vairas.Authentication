extern alias UserManagement;
// These files are compiled only when the sibling User Management source is present, so its namespaces cannot be
// global usings of the project.
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Vairas.UserManagement.Persistence.DataAccess;
using DependencyOptions = UserManagement::Vairas.UserManagement.Configuration.Options.DependencyOptions;
using OutboxOptions = UserManagement::Vairas.UserManagement.Configuration.Options.OutboxOptions;
using UserManagementProgram = UserManagement::Program;

namespace Vairas.Authentication.Tests.Infrastructure;

public sealed class UserManagementFactory(string connection, HttpClient authentication, string secret)
    : WebApplicationFactory<UserManagementProgram>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseContentRoot(
            Path.GetFullPath(Path.Combine(TestEnvironment.Root, "../Vairas.UserManagement/Vairas.UserManagement"))
        );
        builder.ConfigureLogging(l => l.ClearProviders());
        builder.ConfigureTestServices(services =>
        {
            services.RemoveAll<DbContextOptions<VairasDbContext>>();
            services.RemoveAll<Microsoft.EntityFrameworkCore.Infrastructure.IDbContextOptionsConfiguration<VairasDbContext>>();
            services.AddDbContext<VairasDbContext>(o => o.UseNpgsql(connection));
            services.Configure<DependencyOptions>(o =>
            {
                o.AuthBaseUrl = "https://localhost:7100/";
                o.TokenEndpoint = "https://localhost:7100/connect/token";
                o.ClientId = "user-management";
                o.ClientSecret = secret;
            });
            services.Configure<OutboxOptions>(o => o.Enabled = false);
            services
                .AddHttpClient("dependencies")
                .ConfigurePrimaryHttpMessageHandler(() => new AuthenticationBridge(authentication));
            foreach (var scheme in new[] { "User", "Workload" })
            {
                services.PostConfigure<JwtBearerOptions>(scheme, o =>
                {
                    o.Authority = "https://localhost:7100";
                    o.RequireHttpsMetadata = true;
                    o.MetadataAddress = "https://localhost:7100/.well-known/openid-configuration";
                    o.ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(
                        o.MetadataAddress,
                        new OpenIdConnectConfigurationRetriever(),
                        new HttpDocumentRetriever(authentication) { RequireHttps = true }
                    );
                });
            }
        });
    }
}
