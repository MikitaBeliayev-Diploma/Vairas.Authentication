namespace Vairas.Authentication.Domain.Entities;

/// <summary>
/// The letter of one challenge in the outgoing queue. The payload is encrypted and erased as soon as the letter
/// can no longer be sent.
/// </summary>
public sealed class ChallengeDelivery
{
    public required Guid DeliveryId { get; set; }
    public required Guid ChallengeId { get; set; }
    public string? ProtectedPayload { get; set; }
    public DeliveryStatus Status { get; set; } = DeliveryStatus.Pending;
    public int Attempts { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset NextAttemptAt { get; set; }
    public Guid? LeaseId { get; set; }
    public DateTimeOffset? LeasedUntil { get; set; }
    public string? LastErrorCode { get; set; }

    public bool IsLeasedBy(Guid leaseId)
    {
        return Status == DeliveryStatus.Sending && LeaseId == leaseId;
    }

    /// <summary>Hands the letter to one worker for a limited time.</summary>
    public void Lease(DateTimeOffset now, TimeSpan duration)
    {
        Status = DeliveryStatus.Sending;
        Attempts++;
        LeaseId = Guid.NewGuid();
        LeasedUntil = now.Add(duration);
    }

    public void Supersede()
    {
        Status = DeliveryStatus.Superseded;
        ProtectedPayload = null;
    }

    /// <summary>Returns the letter to the queue after an attempt that is known not to have delivered it.</summary>
    public void ScheduleRetry(DateTimeOffset nextAttemptAt, string? errorCode)
    {
        ReleaseLease(errorCode);
        Status = DeliveryStatus.Pending;
        NextAttemptAt = nextAttemptAt;
    }

    /// <summary>Records the final outcome; the letter is not sent again and its payload is erased.</summary>
    public void Finish(DeliveryStatus status, string? errorCode)
    {
        ReleaseLease(errorCode);
        Status = status;
        ProtectedPayload = null;
    }

    private void ReleaseLease(string? errorCode)
    {
        LastErrorCode = errorCode;
        LeaseId = null;
        LeasedUntil = null;
    }
}
