namespace Vairas.Authentication.Business.Interfaces;

/// <summary>The queue of letters as the mail worker sees it.</summary>
public interface IDeliveryQueueRepository
{
    /// <summary>Letters whose worker did not report back in time get the unknown outcome and lose their payload.</summary>
    Task CloseExpiredLeasesAsync(DateTimeOffset now, CancellationToken ct);

    /// <summary>Letters that were never sent before their challenge expired are closed.</summary>
    Task ExpireOverdueAsync(DateTimeOffset now, CancellationToken ct);

    /// <summary>The next letter that is due, locked for this transaction; letters locked by other workers are skipped.</summary>
    Task<ChallengeDelivery?> FindNextDueForUpdateAsync(DateTimeOffset now, CancellationToken ct);
    Task<ChallengeDelivery?> FindForUpdateAsync(Guid deliveryId, CancellationToken ct);

    /// <summary>Whether the challenge of a letter can still be completed by its identity.</summary>
    Task<bool> IsChallengeCurrentAsync(Guid challengeId, DateTimeOffset now, CancellationToken ct);
}
