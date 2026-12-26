namespace Vairas.Authentication.Domain.Entities;

/// <summary>An account at an external identity provider that signs in as a Vairas identity.</summary>
public sealed class ExternalIdentity
{
    public required Guid ExternalIdentityId { get; set; }
    public required Guid IdentityId { get; set; }
    public string Issuer { get; set; } = "";
    public string Subject { get; set; } = "";
    public DateTimeOffset LinkedAt { get; set; }
}
