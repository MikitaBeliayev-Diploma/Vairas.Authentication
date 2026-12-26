namespace Vairas.Authentication.Business.Interfaces;

/// <summary>Sessions and their refresh tokens.</summary>
public interface ISessionRepository
{
    Task<AuthSession?> FindByIdAsync(Guid sessionId, CancellationToken ct);
    Task<List<AuthSession>> FindByIdentityIdAsync(Guid identityId, CancellationToken ct);
    Task<List<RefreshToken>> FindRefreshTokensAsync(Guid sessionId, CancellationToken ct);
    void Add(AuthSession session);
    void Add(RefreshToken token);

    /// <summary>
    /// Exchanges a refresh token for its successor in one database statement. Presenting a token that was already
    /// exchanged revokes the whole session; the function records that itself.
    /// </summary>
    Task<RefreshRotation> RotateRefreshTokenAsync(
        string presentedDigest,
        Guid successorId,
        string successorDigest,
        Guid correlationId,
        DateTimeOffset now,
        CancellationToken ct
    );
}
