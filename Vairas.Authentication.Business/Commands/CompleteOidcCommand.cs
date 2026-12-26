namespace Vairas.Authentication.Business.Commands;

/// <param name="Code">The authorization code the provider handed to the browser.</param>
/// <param name="State">The value that names the sign-in started earlier.</param>
/// <param name="BrowserSecret">The cookie of the browser that started the sign-in.</param>
public sealed record CompleteOidcCommand(string Code, string State, string BrowserSecret);
