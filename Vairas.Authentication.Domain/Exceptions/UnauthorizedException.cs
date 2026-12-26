namespace Vairas.Authentication.Domain.Exceptions;

/// <summary>The credentials, the token or the session did not admit the caller.</summary>
public sealed class UnauthorizedException(
    string message = ErrorMessages.AuthenticationFailed,
    Exception? innerException = null
) : VairasBaseException(message, innerException);
