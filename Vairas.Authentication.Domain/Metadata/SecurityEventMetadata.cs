namespace Vairas.Authentication.Domain.Metadata;

/// <summary>Limits and database names of <see cref="Entities.SecurityEvent"/>.</summary>
public static class SecurityEventMetadata
{
    public const string TableName = "security_event";

    public const int EventTypeMaxLength = 48;
    public const int OutcomeCodeMaxLength = 48;
}
