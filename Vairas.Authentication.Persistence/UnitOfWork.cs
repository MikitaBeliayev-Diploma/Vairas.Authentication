namespace Vairas.Authentication.Persistence;

public sealed class UnitOfWork(AuthDbContext db) : IUnitOfWork
{
    public async Task<IUnitOfWorkTransaction> BeginTransactionAsync(CancellationToken ct)
    {
        // The repositories return tracked entities. Whatever an earlier transaction of the same scope read is stale
        // by now and must not be saved by this one.
        db.ChangeTracker.Clear();
        return new UnitOfWorkTransaction(await db.Database.BeginTransactionAsync(ct));
    }

    /// <summary>
    /// Takes a PostgreSQL advisory lock on a hash of the key. The lock belongs to the transaction and is released
    /// when it ends; EF Core has no equivalent, so this stays a raw statement.
    /// </summary>
    public async Task LockAsync(string key, CancellationToken ct)
    {
        await TakeAdvisoryLockAsync(key, ct);
        await ReloadUnchangedAsync(ct);
    }

    /// <summary>
    /// Besides the advisory lock this locks the identity row itself: the database function that rotates refresh
    /// tokens takes the same row lock, so a rotation and, for example, a password reset never interleave.
    /// </summary>
    public async Task LockIdentityAsync(Guid identityId, CancellationToken ct)
    {
        await TakeAdvisoryLockAsync(LockKeys.Identity(identityId), ct);
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT identity_id FROM identity WHERE identity_id = {identityId} FOR UPDATE",
            ct
        );
        await ReloadUnchangedAsync(ct);
    }

    public Task SaveChangesAsync(CancellationToken ct)
    {
        return db.SaveChangesAsync(ct);
    }

    private async Task TakeAdvisoryLockAsync(string key, CancellationToken ct)
    {
        if (db.Database.CurrentTransaction is null)
        {
            throw new InvalidOperationException("A transaction is required.");
        }

        // Every running instance must derive the same number from the same key.
        var id = BinaryPrimitives.ReadInt64LittleEndian(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
        await db.Database.ExecuteSqlInterpolatedAsync($"SELECT pg_advisory_xact_lock({id})", ct);
    }

    /// <summary>What was read while waiting for the lock may have been changed by its previous holder.</summary>
    private async Task ReloadUnchangedAsync(CancellationToken ct)
    {
        foreach (var entry in db.ChangeTracker.Entries().Where(x => x.State == EntityState.Unchanged).ToArray())
        {
            await entry.ReloadAsync(ct);
        }
    }
}
