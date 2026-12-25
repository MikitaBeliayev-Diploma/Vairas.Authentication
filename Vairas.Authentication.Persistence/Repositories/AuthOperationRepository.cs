namespace Vairas.Authentication.Persistence.Repositories;

public sealed class AuthOperationRepository(AuthDbContext db) : IAuthOperationRepository
{
    public Task<AuthOperation?> FindByIdAsync(Guid operationId, CancellationToken ct)
    {
        return db.Operations.SingleOrDefaultAsync(x => x.OperationId == operationId, ct);
    }

    public void Add(AuthOperation operation)
    {
        db.Operations.Add(operation);
    }
}
