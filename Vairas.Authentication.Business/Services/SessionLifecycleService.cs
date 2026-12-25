namespace Vairas.Authentication.Business.Services;

public sealed class SessionLifecycleService(
    ISessionRepository sessions,
    ISecurityEventRepository events,
    IUserTokenIssuer tokens
) : ISessionLifecycleService
{
    public TokenPairDto Open(Identity identity, AuthMethod method, AuditContext audit, DateTimeOffset now)
    {
        var session = new AuthSession
        {
            SessionId = Guid.NewGuid(),
            IdentityId = identity.IdentityId,
            AuthMethod = method,
            CreatedAt = now,
            ExpiresAt = now.Add(AuthLifetimes.Session),
        };
        var refreshSecret = OpaqueSecret.Generate();
        sessions.Add(session);
        sessions.Add(
            new RefreshToken
            {
                RefreshTokenId = Guid.NewGuid(),
                SessionId = session.SessionId,
                SecretDigest = OpaqueSecret.Digest(refreshSecret),
                CreatedAt = now,
                ExpiresAt = now.Add(AuthLifetimes.RefreshToken),
            }
        );
        events.Add(
            audit.ToSecurityEvent(
                SecurityEventTypes.SessionCreated,
                SecurityOutcomes.Succeeded,
                now,
                identity.IdentityId,
                session.SessionId
            )
        );
        return IssueTokens(session, refreshSecret, now);
    }

    public TokenPairDto IssueTokens(AuthSession session, string refreshSecret, DateTimeOffset now)
    {
        var seconds = (int)Math.Min(tokens.LifetimeSeconds, (session.ExpiresAt - now).TotalSeconds);
        if (seconds <= 0)
        {
            throw new UnauthorizedException();
        }

        var accessToken = tokens.Issue(session.IdentityId, session.SessionId, now, now.AddSeconds(seconds));
        return new(accessToken, refreshSecret, TokenTypes.Bearer, seconds, session.IdentityId, session.SessionId);
    }

    public async Task RevokeAsync(
        AuthSession session,
        RevocationReason reason,
        DateTimeOffset now,
        CancellationToken ct
    )
    {
        session.Revoke(reason, now);
        foreach (var token in await sessions.FindRefreshTokensAsync(session.SessionId, ct))
        {
            token.Revoke(now);
        }
    }
}
