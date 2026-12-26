namespace Vairas.Authentication.Domain.Entities;

/// <summary>A one-time secret emailed to the login address; only its digest is stored.</summary>
public sealed class AccountChallenge
{
    public required Guid ChallengeId { get; set; }
    public required Guid IdentityId { get; set; }
    public ChallengePurpose Purpose { get; set; }
    public string LoginEmail { get; set; } = "";
    public long CredentialRevision { get; set; }
    public string SecretDigest { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public DateTimeOffset? InvalidatedAt { get; set; }

    public bool IsOpen => ConsumedAt is null && InvalidatedAt is null;

    /// <summary>
    /// Whether the challenge may still be completed for this identity: it is open and not expired, and neither the
    /// credentials nor the login address changed since it was issued.
    /// </summary>
    public bool IsUsableBy(Identity? identity, DateTimeOffset now)
    {
        return identity is { IsEnabled: true }
            && IsOpen
            && ExpiresAt > now
            && CredentialRevision == identity.CredentialRevision
            && LoginEmail == identity.LoginEmail;
    }

    public void Invalidate(DateTimeOffset now)
    {
        InvalidatedAt ??= now;
    }

    public void Consume(DateTimeOffset now)
    {
        ConsumedAt = now;
    }
}
