namespace Vairas.Authentication.Domain.Exceptions;

/// <summary>The operation conflicts with what was recorded earlier under the same key.</summary>
public sealed class ConflictException(
    string message = ErrorMessages.OperationConflict,
    Exception? innerException = null
) : VairasBaseException(message, innerException);
