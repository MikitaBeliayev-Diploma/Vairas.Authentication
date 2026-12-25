namespace Vairas.Authentication.Persistence.Repositories;

public sealed class SessionRepository(AuthDbContext db) : ISessionRepository
{
    // The rotation is one database function so that the check of the presented token, its consumption, the insert
    // of the successor and, for a replayed token, the revocation of the session cannot be separated.
    private const string RotateSql = """
        SELECT outcome AS "Outcome", identity_id AS "IdentityId", session_id AS "SessionId"
        FROM auth_rotate_refresh(@presented, @successor_id, @successor_digest, @correlation, @now)
        """;

    public Task<AuthSession?> FindByIdAsync(Guid sessionId, CancellationToken ct)
    {
        return db.Sessions.SingleOrDefaultAsync(x => x.SessionId == sessionId, ct);
    }

    public Task<List<AuthSession>> FindByIdentityIdAsync(Guid identityId, CancellationToken ct)
    {
        return db.Sessions.Where(x => x.IdentityId == identityId).ToListAsync(ct);
    }

    public Task<List<RefreshToken>> FindRefreshTokensAsync(Guid sessionId, CancellationToken ct)
    {
        return db.RefreshTokens.Where(x => x.SessionId == sessionId).ToListAsync(ct);
    }

    public void Add(AuthSession session)
    {
        db.Sessions.Add(session);
    }

    public void Add(RefreshToken token)
    {
        db.RefreshTokens.Add(token);
    }

    public async Task<RefreshRotation> RotateRefreshTokenAsync(
        string presentedDigest,
        Guid successorId,
        string successorDigest,
        Guid correlationId,
        DateTimeOffset now,
        CancellationToken ct
    )
    {
        var rows = await db
            .Database.SqlQueryRaw<RefreshRotationRow>(
                RotateSql,
                new NpgsqlParameter("presented", presentedDigest),
                new NpgsqlParameter("successor_id", successorId),
                new NpgsqlParameter("successor_digest", successorDigest),
                new NpgsqlParameter("correlation", correlationId),
                new NpgsqlParameter("now", NpgsqlDbType.TimestampTz) { Value = now.ToUniversalTime() }
            )
            .ToListAsync(ct);
        var row = rows.Single();
        return new(row.Outcome, row.IdentityId, row.SessionId);
    }
}
