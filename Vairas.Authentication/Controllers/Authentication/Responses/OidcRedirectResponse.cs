namespace Vairas.Authentication.Controllers.Authentication.Responses;

/// <summary>An external authorization URL; the browser must retain the correlation cookie.</summary>
public sealed record OidcRedirectResponse(string AuthorizationUrl);
