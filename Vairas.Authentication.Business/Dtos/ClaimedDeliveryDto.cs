namespace Vairas.Authentication.Business.Dtos;

/// <summary>A letter leased to the calling worker.</summary>
public sealed record ClaimedDeliveryDto(
    Guid DeliveryId,
    Guid ChallengeId,
    Guid LeaseId,
    string ProtectedPayload,
    int Attempts
);
