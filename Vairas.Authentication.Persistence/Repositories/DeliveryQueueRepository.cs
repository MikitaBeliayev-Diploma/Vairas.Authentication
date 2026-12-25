namespace Vairas.Authentication.Persistence.Repositories;

public sealed class DeliveryQueueRepository(AuthDbContext db) : IDeliveryQueueRepository
{
    // FOR UPDATE SKIP LOCKED lets several workers take different letters without waiting for each other; EF Core
    // cannot express it. The status is written into the text so that the partial index on waiting letters is used.
    private const string NextDueSql = $"""
        SELECT * FROM {ChallengeDeliveryMetadata.TableName}
        WHERE status = '{nameof(DeliveryStatus.Pending)}' AND next_attempt_at <= @now AND expires_at > @now
        ORDER BY next_attempt_at, created_at
        LIMIT 1
        FOR UPDATE SKIP LOCKED
        """;

    // The row is locked until the worker's report is saved, so two reports for one letter cannot interleave.
    private const string ForUpdateSql = $"""
        SELECT * FROM {ChallengeDeliveryMetadata.TableName} WHERE delivery_id = @delivery_id FOR UPDATE
        """;

    public Task CloseExpiredLeasesAsync(DateTimeOffset now, CancellationToken ct)
    {
        return db
            .Deliveries.Where(x => x.Status == DeliveryStatus.Sending && x.LeasedUntil <= now)
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(x => x.Status, DeliveryStatus.Unknown)
                        .SetProperty(x => x.ProtectedPayload, (string?)null)
                        .SetProperty(x => x.LastErrorCode, DeliveryErrorCodes.LeaseExpired)
                        .SetProperty(x => x.LeaseId, (Guid?)null)
                        .SetProperty(x => x.LeasedUntil, (DateTimeOffset?)null),
                ct
            );
    }

    public Task ExpireOverdueAsync(DateTimeOffset now, CancellationToken ct)
    {
        return db
            .Deliveries.Where(x => x.Status == DeliveryStatus.Pending && x.ExpiresAt <= now)
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(x => x.Status, DeliveryStatus.Expired)
                        .SetProperty(x => x.ProtectedPayload, (string?)null),
                ct
            );
    }

    public async Task<ChallengeDelivery?> FindNextDueForUpdateAsync(DateTimeOffset now, CancellationToken ct)
    {
        var rows = await db
            .Deliveries.FromSqlRaw(
                NextDueSql,
                new NpgsqlParameter("now", NpgsqlDbType.TimestampTz) { Value = now.ToUniversalTime() }
            )
            .ToListAsync(ct);
        return rows.SingleOrDefault();
    }

    public async Task<ChallengeDelivery?> FindForUpdateAsync(Guid deliveryId, CancellationToken ct)
    {
        var rows = await db
            .Deliveries.FromSqlRaw(ForUpdateSql, new NpgsqlParameter("delivery_id", deliveryId))
            .ToListAsync(ct);
        return rows.SingleOrDefault();
    }

    public Task<bool> IsChallengeCurrentAsync(Guid challengeId, DateTimeOffset now, CancellationToken ct)
    {
        return (
            from challenge in db.Challenges
            join identity in db.Identities on challenge.IdentityId equals identity.IdentityId
            where
                challenge.ChallengeId == challengeId
                && challenge.ConsumedAt == null
                && challenge.InvalidatedAt == null
                && challenge.ExpiresAt > now
                && identity.SecurityState == SecurityState.Enabled
                && identity.CredentialRevision == challenge.CredentialRevision
                && identity.LoginEmail == challenge.LoginEmail
            select challenge.ChallengeId
        ).AnyAsync(ct);
    }
}
