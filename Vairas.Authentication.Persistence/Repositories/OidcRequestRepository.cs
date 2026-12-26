namespace Vairas.Authentication.Persistence.Repositories;

public sealed class OidcRequestRepository(AuthDbContext db) : IOidcRequestRepository
{
    public Task<OidcRequest?> FindByStateDigestAsync(string stateDigest, CancellationToken ct)
    {
        return db.OidcRequests.SingleOrDefaultAsync(x => x.StateDigest == stateDigest, ct);
    }

    public void Add(OidcRequest request)
    {
        db.OidcRequests.Add(request);
    }
}
