namespace Vairas.Authentication.Business.Interfaces;

public interface IOidcProvider
{
    /// <summary>Refuses an issuer or a redirect address that is not configured.</summary>
    void Validate(string issuer, string redirectUri);
    Task<string> AuthorizationUrlAsync(
        string issuer,
        string redirectUri,
        string state,
        string nonce,
        string verifier,
        CancellationToken ct
    );
    Task<ExternalSubject> ExchangeAsync(
        string issuer,
        string redirectUri,
        string code,
        OidcSecrets secrets,
        CancellationToken ct
    );
}
