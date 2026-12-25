namespace Vairas.Authentication.Security.Tokens;

/// <summary>
/// A refused token exchange. Unlike the other expected errors it carries its reason: the token endpoint must name
/// it in the <c>error</c> field of an OAuth error response, and clients tell the reasons apart by that value.
/// The message never says more than that the exchange is not permitted.
/// </summary>
public sealed class TokenExchangeException(TokenExchangeError error, Exception? innerException = null)
    : VairasBaseException(ApiConstants.TokenExchangeNotPermittedTitle, innerException)
{
    public TokenExchangeError Error { get; } = error;
}
