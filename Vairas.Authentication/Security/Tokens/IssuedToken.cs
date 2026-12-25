namespace Vairas.Authentication.Security.Tokens;

/// <summary>A token issued to another service. The issued token type is set only for a token exchange.</summary>
public sealed record IssuedToken(
    string AccessToken,
    string TokenType,
    int ExpiresIn,
    string Scope,
    string? IssuedTokenType = null
);
