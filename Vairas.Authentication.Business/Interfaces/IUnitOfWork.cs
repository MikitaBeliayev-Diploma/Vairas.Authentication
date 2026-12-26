namespace Vairas.Authentication.Business.Interfaces;

/// <summary>One database transaction across the repositories.</summary>
public interface IUnitOfWork
{
    Task<IUnitOfWorkTransaction> BeginTransactionAsync(CancellationToken ct);

    /// <summary>
    /// Serializes work on a key until the current transaction ends. Whatever was read before the lock is refreshed,
    /// because it may have changed while waiting.
    /// </summary>
    Task LockAsync(string key, CancellationToken ct);

    /// <summary>
    /// Serializes work on an identity, also against the database function that rotates refresh tokens, which locks
    /// the identity row.
    /// </summary>
    Task LockIdentityAsync(Guid identityId, CancellationToken ct);
    Task SaveChangesAsync(CancellationToken ct);
}
