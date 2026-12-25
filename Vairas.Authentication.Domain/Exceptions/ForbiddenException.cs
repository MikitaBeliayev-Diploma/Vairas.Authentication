namespace Vairas.Authentication.Domain.Exceptions;

/// <summary>The caller is authenticated but not allowed to perform the operation.</summary>
public sealed class ForbiddenException(string message = ErrorMessages.AccessDenied, Exception? innerException = null)
    : VairasBaseException(message, innerException);
