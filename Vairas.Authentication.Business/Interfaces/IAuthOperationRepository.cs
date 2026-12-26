namespace Vairas.Authentication.Business.Interfaces;

public interface IAuthOperationRepository
{
    Task<AuthOperation?> FindByIdAsync(Guid operationId, CancellationToken ct);
    void Add(AuthOperation operation);
}
