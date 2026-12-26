namespace Vairas.Authentication.Domain.Entities;

/// <summary>An append-only audit record of something that happened to an identity or a session.</summary>
public sealed class SecurityEvent
{
    public required Guid EventId { get; set; }
    public Guid? IdentityId { get; set; }
    public Guid? SessionId { get; set; }
    public string EventType { get; set; } = "";
    public string OutcomeCode { get; set; } = "";
    public Guid CorrelationId { get; set; }
    public DateTimeOffset OccurredAt { get; set; }
}
