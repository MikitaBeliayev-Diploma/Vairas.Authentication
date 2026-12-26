namespace Vairas.Authentication.Business.Interfaces;

/// <summary>Opening and revoking sessions; every method runs inside the caller's transaction.</summary>
public interface ISessionLifecycleService
{
    TokenPairDto Open(Identity identity, AuthMethod method, AuditContext audit, DateTimeOffset now);

    /// <summary>An access token for the session, never living longer than the session itself.</summary>
    TokenPairDto IssueTokens(AuthSession session, string refreshSecret, DateTimeOffset now);
    Task RevokeAsync(AuthSession session, RevocationReason reason, DateTimeOffset now, CancellationToken ct);
}
