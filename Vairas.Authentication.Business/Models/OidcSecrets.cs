namespace Vairas.Authentication.Business.Models;

/// <summary>
/// The PKCE verifier and the nonce of a started sign-in. Stored encrypted as JSON with the request, so the
/// property names must not change.
/// </summary>
public sealed record OidcSecrets(string Verifier, string Nonce);
