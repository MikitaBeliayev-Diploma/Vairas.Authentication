namespace Vairas.Authentication.Domain.Exceptions;

/// <summary>The request is malformed or fails validation.</summary>
public sealed class BadRequestException(
    string message = ErrorMessages.RequestNotValid,
    Exception? innerException = null
) : VairasBaseException(message, innerException);
