namespace Vairas.Authentication.Domain.Exceptions;

/// <summary>The resource does not exist or is outside the caller's scope.</summary>
public sealed class NotFoundException(string message = ErrorMessages.NotFound, Exception? innerException = null)
    : VairasBaseException(message, innerException);
