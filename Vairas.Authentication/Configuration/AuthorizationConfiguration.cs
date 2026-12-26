namespace Vairas.Authentication.Configuration;

public static class AuthorizationConfiguration
{
    public static IServiceCollection AddWorkloadAuthorization(this IServiceCollection services)
    {
        services.AddAuthorization(options =>
        {
            foreach (
                var scope in new[] { AuthorizationPolicies.IdentityValidate, AuthorizationPolicies.IdentityContactRead }
            )
            {
                options.AddPolicy(scope, policy =>
                    policy
                        .AddAuthenticationSchemes(SecurityConstants.WorkloadScheme)
                        .RequireAuthenticatedUser()
                        .AddRequirements(new WorkloadScope(scope))
                );
            }
        });
        services.AddSingleton<IAuthorizationHandler, WorkloadScopeHandler>();
        return services;
    }
}
