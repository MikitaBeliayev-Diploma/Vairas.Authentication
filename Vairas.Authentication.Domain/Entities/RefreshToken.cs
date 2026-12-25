namespace Vairas.Authentication.Domain.Entities;

/// <summary>
/// One link in the chain of refresh tokens of a session. Only the digest of the secret is stored; each token is
/// exchanged once for its successor.
/// </summary>
public sealed class RefreshToken
{
    public required Guid RefreshTokenId { get; set; }
    public required Guid SessionId { get; set; }
    public Guid? ParentTokenId { get; set; }
    public string SecretDigest { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }

    public void Revoke(DateTimeOffset now)
    {
        // Never before the token's own creation, for the same reason as in AuthSession.Revoke.
        RevokedAt ??= now > CreatedAt ? now : CreatedAt;
    }
}
