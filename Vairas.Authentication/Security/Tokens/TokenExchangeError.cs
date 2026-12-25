namespace Vairas.Authentication.Security.Tokens;

/// <summary>Why a token exchange was refused, in the terms of OAuth 2.0 (RFC 6749, RFC 8693, RFC 8707).</summary>
public enum TokenExchangeError
{
    /// <summary>The subject token, the request or the session behind it is not acceptable.</summary>
    InvalidGrant,

    /// <summary>The requested scopes are not allowed for this exchange.</summary>
    InvalidScope,

    /// <summary>The requested resource is not one this client may exchange a token for.</summary>
    InvalidTarget,

    /// <summary>Token exchange is switched off.</summary>
    UnsupportedGrantType,
}
