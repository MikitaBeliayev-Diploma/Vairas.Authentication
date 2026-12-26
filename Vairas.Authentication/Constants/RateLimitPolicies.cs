namespace Vairas.Authentication.Constants;

/// <summary>Names of the request limits per caller address and their defaults per minute.</summary>
public static class RateLimitPolicies
{
    /// <summary>Endpoints a browser calls without being signed in.</summary>
    public const string Public = "public";

    /// <summary>The token endpoint for other services.</summary>
    public const string Token = "token";

    public const int PublicRequestsPerMinute = 30;
    public const int TokenRequestsPerMinute = 600;
}
