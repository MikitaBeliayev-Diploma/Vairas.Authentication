namespace Vairas.Authentication.Business.Mappings;

public static class SecurityEventMappings
{
    public static SecurityEvent ToSecurityEvent(
        this AuditContext audit,
        string eventType,
        string outcome,
        DateTimeOffset now,
        Guid? identityId = null,
        Guid? sessionId = null
    )
    {
        return new SecurityEvent
        {
            EventId = Guid.NewGuid(),
            IdentityId = identityId,
            SessionId = sessionId,
            EventType = eventType,
            OutcomeCode = outcome,
            CorrelationId = audit.CorrelationId,
            OccurredAt = now,
        };
    }
}
