namespace Vairas.Authentication.Domain.Entities;

public sealed class AuthSession
{
    public required Guid SessionId { get; set; }
    public required Guid IdentityId { get; set; }
    public AuthMethod AuthMethod { get; set; } = AuthMethod.Password;
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public RevocationReason? RevocationReason { get; set; }

    /// <summary>
    /// Whether the session currently admits its identity: the identity is enabled, the session is its own, and the
    /// session is neither revoked nor expired.
    /// </summary>
    public static bool IsActive(Identity? identity, AuthSession? session, DateTimeOffset now)
    {
        return identity is { IsEnabled: true }
            && session is not null
            && session.IdentityId == identity.IdentityId
            && session.RevokedAt is null
            && session.ExpiresAt > now;
    }

    /// <summary>The first revocation wins: a session revoked earlier keeps its time and reason.</summary>
    public void Revoke(RevocationReason reason, DateTimeOffset now)
    {
        // Another instance's clock may have run ahead when it created the session; a revocation is never stamped
        // before the fact it revokes (the database checks revoked_at >= created_at).
        RevokedAt ??= now > CreatedAt ? now : CreatedAt;
        RevocationReason ??= reason;
    }
}
