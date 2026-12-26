namespace Vairas.Authentication.HealthChecks;

/// <summary>
/// Ready means the service can do its two jobs that need keys: sign a token that stays valid for its whole
/// lifetime, and encrypt and decrypt a stored secret.
/// </summary>
public sealed class KeyMaterialHealthCheck(SigningKeys keys, ISecretProtector protection) : IHealthCheck
{
    // The reason is not told to the caller of the health endpoint.
    private const string Unavailable = "Authentication resources unavailable.";

    public Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default
    )
    {
        try
        {
            var probe = OpaqueSecret.Generate();
            var ready =
                keys.CanIssueTokens
                && keys.ValidationKeys.Count > 0
                && protection.Unprotect(ProtectionPurposes.Health, protection.Protect(ProtectionPurposes.Health, probe))
                    == probe;
            return Task.FromResult(ready ? HealthCheckResult.Healthy() : HealthCheckResult.Unhealthy(Unavailable));
        }
        catch (Exception exception) when (exception is VairasBaseException or CryptographicException)
        {
            return Task.FromResult(HealthCheckResult.Unhealthy(Unavailable, exception));
        }
    }
}
