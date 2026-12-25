namespace Vairas.Authentication.Controllers.Authentication.Requests;

/// <summary>Complete a browser-correlated OIDC authorization-code transaction.</summary>
public sealed record OidcCallbackRequest(string Code, string State);
