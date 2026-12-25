namespace Vairas.Authentication.Domain.Entities;

public sealed class PasswordCredential
{
    public required Guid IdentityId { get; set; }
    public string PasswordHash { get; set; } = "";
    public DateTimeOffset ChangedAt { get; set; }

    public void Change(string passwordHash, DateTimeOffset now)
    {
        PasswordHash = passwordHash;
        ChangedAt = now;
    }
}
