namespace Vairas.Authentication.Domain.Entities;

/// <summary>
/// The remembered outcome of a session revocation, kept under the caller's idempotency key so that a repeated
/// request gets the first answer.
/// </summary>
public sealed class AuthOperation
{
    public required Guid OperationId { get; set; }
    public required Guid IdentityId { get; set; }
    public required Guid SourceSessionId { get; set; }
    public required Guid TargetSessionId { get; set; }
    public string Fingerprint { get; set; } = "";
    public int OutcomeStatus { get; set; } = OperationOutcomes.Succeeded;
    public DateTimeOffset RecordedAt { get; set; }

    public bool Succeeded => OutcomeStatus == OperationOutcomes.Succeeded;

    /// <summary>Whether this is the record of the session revoking itself.</summary>
    public bool IsSelfRevocationOf(Guid sessionId)
    {
        return Succeeded && SourceSessionId == sessionId && TargetSessionId == sessionId;
    }
}
