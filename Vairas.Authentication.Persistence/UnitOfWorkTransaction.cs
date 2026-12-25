namespace Vairas.Authentication.Persistence;

internal sealed class UnitOfWorkTransaction(IDbContextTransaction transaction) : IUnitOfWorkTransaction
{
    public Task CommitAsync(CancellationToken ct)
    {
        return transaction.CommitAsync(ct);
    }

    public ValueTask DisposeAsync()
    {
        return transaction.DisposeAsync();
    }
}
