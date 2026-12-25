namespace Vairas.Authentication.Configuration.Options;

/// <summary>Bound from "RateLimits": optional override of the per-IP request budget for the public and token policies.</summary>
public sealed class RateLimitOptions
{
    public int? RequestsPerMinute { get; set; }

    /// <summary>
    /// Limit of the workload token endpoint per caller address. Workloads request several tokens for one user action
    /// (an assistant message needs about four exchanges), so this is higher than the limit of the public endpoints.
    /// </summary>
    public int? TokenRequestsPerMinute { get; set; }
}
