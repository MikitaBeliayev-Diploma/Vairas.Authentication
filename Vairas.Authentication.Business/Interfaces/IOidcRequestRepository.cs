namespace Vairas.Authentication.Business.Interfaces;

public interface IOidcRequestRepository
{
    Task<OidcRequest?> FindByStateDigestAsync(string stateDigest, CancellationToken ct);
    void Add(OidcRequest request);
}
