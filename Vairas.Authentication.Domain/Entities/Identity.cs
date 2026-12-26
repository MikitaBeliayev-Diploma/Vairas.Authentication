namespace Vairas.Authentication.Domain.Entities;

public sealed class Identity
{
    public required Guid IdentityId { get; set; }
    public string? LoginEmail { get; set; }
    public DateTimeOffset? EmailVerifiedAt { get; set; }
    public SecurityState SecurityState { get; set; } = SecurityState.Enabled;
    public long CredentialRevision { get; set; } = 1;
    public DateTimeOffset CreatedAt { get; set; }

    public bool IsEnabled => SecurityState == SecurityState.Enabled;

    public bool HasVerifiedEmail => EmailVerifiedAt is not null;

    public void VerifyEmail(DateTimeOffset now)
    {
        EmailVerifiedAt ??= now;
    }

    /// <summary>
    /// Marks the credentials as changed. Challenges and login attempts that started under the previous revision
    /// stop being usable.
    /// </summary>
    public void AdvanceCredentialRevision()
    {
        CredentialRevision++;
    }
}
