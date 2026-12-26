namespace Vairas.Authentication.Business.Commands;

/// <param name="BrowserSecret">The value of the cookie that binds the sign-in to the browser that started it.</param>
public sealed record BeginOidcCommand(string Issuer, string RedirectUri, OidcPurpose Purpose, string BrowserSecret);
