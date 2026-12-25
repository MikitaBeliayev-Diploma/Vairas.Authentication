namespace Vairas.Authentication.Business.Dtos;

/// <param name="AuthorizationUrl">Where the browser goes to sign in at the provider.</param>
/// <param name="State">The value the provider returns; it names the browser cookie.</param>
public sealed record OidcStartDto(string AuthorizationUrl, string State);
