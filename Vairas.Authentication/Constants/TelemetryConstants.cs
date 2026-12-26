namespace Vairas.Authentication.Constants;

/// <summary>Names under which the service reports traces and metrics.</summary>
public static class TelemetryConstants
{
    public const string ServiceName = "vairas-authentication";
    public const string SourceName = "Vairas.Authentication";

    public const string DeliverChallengeActivity = "DeliverChallenge";
    public const string DeliveryIdTag = "delivery.id";

    public const string DeliveriesCounter = "auth.challenge.deliveries";
    public const string StatusTag = "status";
}
