namespace Vairas.Authentication.Business.Interfaces;

/// <summary>Rolls back on disposal unless it was committed.</summary>
public interface IUnitOfWorkTransaction : IAsyncDisposable
{
    Task CommitAsync(CancellationToken ct);
}
