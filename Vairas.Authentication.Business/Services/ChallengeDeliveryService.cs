namespace Vairas.Authentication.Business.Services;

public sealed class ChallengeDeliveryService(
    IDeliveryQueueRepository queue,
    IUnitOfWork unitOfWork,
    ISecretProtector protection,
    IChallengeSender sender,
    TimeProvider clock
) : IChallengeDeliveryService
{
    public async Task<ClaimedDeliveryDto?> ClaimAsync(CancellationToken ct)
    {
        var now = clock.GetDatabaseNow();

        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        // A worker may have died after the mail server accepted the letter, so an expired lease does not prove
        // that nothing was delivered: such a letter is closed rather than sent again.
        await queue.CloseExpiredLeasesAsync(now, ct);
        await queue.ExpireOverdueAsync(now, ct);
        var delivery = await queue.FindNextDueForUpdateAsync(now, ct);
        if (delivery is null)
        {
            await transaction.CommitAsync(ct);
            return null;
        }

        var current = await queue.IsChallengeCurrentAsync(delivery.ChallengeId, now, ct);
        if (current)
        {
            delivery.Lease(now, DeliveryLimits.Lease);
        }
        else
        {
            delivery.Supersede();
        }

        await unitOfWork.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return current ? delivery.ToClaimedDto() : null;
    }

    public async Task<DeliveryAttempt> SendAsync(ClaimedDeliveryDto delivery, CancellationToken ct)
    {
        try
        {
            // The challenge may have been completed or replaced since the letter was claimed.
            if (!await queue.IsChallengeCurrentAsync(delivery.ChallengeId, clock.GetDatabaseNow(), ct))
            {
                return new(DeliveryOutcome.Superseded);
            }

            var payload = protection.Unprotect(ProtectionPurposes.Mail, delivery.ProtectedPayload);
            var mail = JsonSerializer.Deserialize<ChallengeMail>(payload) ?? throw new JsonException();
            return await sender.SendAsync(mail, ct);
        }
        catch (Exception exception) when (exception is VairasBaseException or JsonException)
        {
            return new(DeliveryOutcome.Failed, DeliveryErrorCodes.PayloadUnavailable);
        }
    }

    public async Task CompleteAsync(Guid deliveryId, Guid leaseId, DeliveryAttempt attempt, CancellationToken ct)
    {
        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        var delivery = await queue.FindForUpdateAsync(deliveryId, ct);
        // A worker whose lease ran out has lost the letter: its late report changes nothing.
        if (delivery is null || !delivery.IsLeasedBy(leaseId))
        {
            return;
        }

        var mayRetry =
            attempt.Outcome == DeliveryOutcome.Retry
            && delivery.Attempts < DeliveryLimits.MaxAttempts
            && delivery.ExpiresAt > clock.GetUtcNow();
        if (mayRetry)
        {
            var backoffSeconds = Math.Min(DeliveryLimits.MaxBackoffSeconds, Math.Pow(2, delivery.Attempts));
            delivery.ScheduleRetry(clock.GetDatabaseNow().AddSeconds(backoffSeconds), attempt.ErrorCode);
        }
        else
        {
            delivery.Finish(attempt.Outcome.ToFinalStatus(), attempt.ErrorCode);
        }

        await unitOfWork.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
    }
}
