namespace Vairas.Authentication.Configuration;

/// <summary>Bearer validation for user tokens and internal workload tokens issued by this service.</summary>
public static class AuthenticationConfiguration
{
    public static IServiceCollection AddBearerAuthentication(this IServiceCollection services)
    {
        services
            .AddAuthentication(SecurityConstants.UserScheme)
            .AddJwtBearer(SecurityConstants.UserScheme, _ => { })
            .AddJwtBearer(SecurityConstants.WorkloadScheme, _ => { });
        foreach (var scheme in new[] { SecurityConstants.UserScheme, SecurityConstants.WorkloadScheme })
        {
            var forUsers = scheme == SecurityConstants.UserScheme;
            services
                .AddOptions<JwtBearerOptions>(scheme)
                .Configure<SigningKeys, AuthOptions>(
                    (options, keys, settings) =>
                    {
                        options.MapInboundClaims = false;
                        options.IncludeErrorDetails = false;
                        options.TokenValidationParameters = new()
                        {
                            ValidateIssuer = true,
                            ValidIssuer = settings.Issuer,
                            ValidateAudience = true,
                            ValidAudience = forUsers ? settings.UserAudience : settings.WorkloadAudience,
                            ValidateLifetime = true,
                            RequireExpirationTime = true,
                            ValidateIssuerSigningKey = true,
                            IssuerSigningKeys = keys.ValidationKeys,
                            RequireSignedTokens = true,
                            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                            ClockSkew = SecurityConstants.ClockSkew,
                            NameClaimType = SecurityConstants.SubjectClaim,
                        };
                        options.Events = new()
                        {
                            OnTokenValidated = context =>
                            {
                                if (forUsers && !HasUserBinding(context.Principal!))
                                {
                                    context.Fail("Invalid user binding.");
                                }

                                return Task.CompletedTask;
                            },
                            OnChallenge = context =>
                            {
                                context.HandleResponse();
                                context.Response.Headers.WWWAuthenticate = SecurityConstants.BearerScheme;
                                return context.HttpContext.WriteProblemAsync(
                                    StatusCodes.Status401Unauthorized,
                                    ApiErrorCodes.AuthenticationRequired,
                                    ApiConstants.AuthenticationRequiredTitle
                                );
                            },
                            OnForbidden = context =>
                                context.HttpContext.WriteProblemAsync(
                                    StatusCodes.Status403Forbidden,
                                    ApiErrorCodes.AccessDenied,
                                    ApiConstants.AccessDeniedTitle
                                ),
                        };
                    }
                );
        }

        return services;
    }

    /// <summary>A user token names its identity and its session.</summary>
    private static bool HasUserBinding(ClaimsPrincipal principal)
    {
        return Guid.TryParse(principal.FindFirstValue(SecurityConstants.SubjectClaim), out var identityId)
            && identityId != Guid.Empty
            && Guid.TryParse(principal.FindFirstValue(SecurityConstants.SessionIdClaim), out var sessionId)
            && sessionId != Guid.Empty;
    }
}
