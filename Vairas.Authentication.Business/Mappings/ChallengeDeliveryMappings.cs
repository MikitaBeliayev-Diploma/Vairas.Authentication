namespace Vairas.Authentication.Business.Mappings;

public static class ChallengeDeliveryMappings
{
    /// <summary>A leased delivery always has a lease and a payload.</summary>
    public static ClaimedDeliveryDto ToClaimedDto(this ChallengeDelivery delivery)
    {
        return new(
            delivery.DeliveryId,
            delivery.ChallengeId,
            delivery.LeaseId!.Value,
            delivery.ProtectedPayload!,
            delivery.Attempts
        );
    }

    /// <summary>The status a letter ends in once it is not tried again.</summary>
    public static DeliveryStatus ToFinalStatus(this DeliveryOutcome outcome)
    {
        return outcome switch
        {
            DeliveryOutcome.Sent => DeliveryStatus.Sent,
            DeliveryOutcome.Unknown => DeliveryStatus.Unknown,
            DeliveryOutcome.Superseded => DeliveryStatus.Superseded,
            _ => DeliveryStatus.Failed,
        };
    }
}
