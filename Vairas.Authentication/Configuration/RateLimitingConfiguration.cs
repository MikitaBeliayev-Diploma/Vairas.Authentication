namespace Vairas.Authentication.Configuration;

public static class RateLimitingConfiguration
{
    private const string UnknownCaller = "unknown";

    public static IServiceCollection AddPerAddressRateLimiting(this IServiceCollection services)
    {
        services.AddRateLimiter(options =>
        {
            foreach (var policy in new[] { RateLimitPolicies.Public, RateLimitPolicies.Token })
            {
                options.AddPolicy(policy, http =>
                    RateLimitPartition.GetFixedWindowLimiter(
                        http.Connection.RemoteIpAddress?.ToString() ?? UnknownCaller,
                        _ => new FixedWindowRateLimiterOptions
                        {
                            PermitLimit = PermitLimit(
                                policy,
                                http.RequestServices.GetRequiredService<IOptions<RateLimitOptions>>().Value
                            ),
                            Window = TimeSpan.FromMinutes(1),
                            QueueLimit = 0,
                        }
                    )
                );
            }

            options.OnRejected = async (context, _) =>
            {
                context.HttpContext.Response.Headers.RetryAfter = ApiConstants.RetryAfterSeconds;
                await context.HttpContext.WriteProblemAsync(
                    StatusCodes.Status429TooManyRequests,
                    ApiErrorCodes.RateLimited,
                    ApiConstants.TooManyRequestsTitle
                );
            };
        });
        return services;
    }

    /// <summary>The token endpoint falls back to the general limit when it has none of its own.</summary>
    private static int PermitLimit(string policy, RateLimitOptions limits)
    {
        if (policy == RateLimitPolicies.Token)
        {
            return limits.TokenRequestsPerMinute
                ?? limits.RequestsPerMinute
                ?? RateLimitPolicies.TokenRequestsPerMinute;
        }

        return limits.RequestsPerMinute ?? RateLimitPolicies.PublicRequestsPerMinute;
    }
}
