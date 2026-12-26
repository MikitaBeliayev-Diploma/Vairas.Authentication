namespace Vairas.Authentication.Business.Interfaces;

/// <summary>The steps of the mail worker: take a letter, send it, record how that ended.</summary>
public interface IChallengeDeliveryService
{
    Task<ClaimedDeliveryDto?> ClaimAsync(CancellationToken ct);
    Task<DeliveryAttempt> SendAsync(ClaimedDeliveryDto delivery, CancellationToken ct);
    Task CompleteAsync(Guid deliveryId, Guid leaseId, DeliveryAttempt attempt, CancellationToken ct);
}
