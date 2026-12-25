namespace Vairas.Authentication.Constants;

/// <summary>Names of configuration sections and keys read by the host.</summary>
public static class ConfigurationConstants
{
    public const string ConnectionStringName = "Authentication";

    public const string AuthenticationSection = "Authentication";
    public const string SmtpSection = "Smtp";
    public const string ProtectionSection = "Protection";
    public const string RateLimitsSection = "RateLimits";

    public const string OtlpEndpointKey = "OTEL_EXPORTER_OTLP_ENDPOINT";
}
