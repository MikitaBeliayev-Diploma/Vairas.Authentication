namespace Vairas.Authentication.Constants;

/// <summary>Outgoing calls: the external identity providers and the mail server.</summary>
public static class IntegrationConstants
{
    public const string OidcClientName = "oidc";
    public static readonly TimeSpan OidcTimeout = TimeSpan.FromSeconds(10);
    public const string OidcDiscoveryPath = "/.well-known/openid-configuration";

    /// <summary>Larger answers of a provider are refused instead of being read into memory.</summary>
    public const int OidcMaxResponseBytes = 262144;
    public const int OidcMaxIdTokenBytes = 65536;

    public const int SmtpTimeoutMilliseconds = 15000;
}
