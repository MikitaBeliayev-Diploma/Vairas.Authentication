namespace Vairas.Authentication.Domain.Exceptions;

/// <summary>An attempt limit per account or per hashing slot was exceeded; the caller retries later.</summary>
public sealed class TooManyRequestsException(
    string message = ErrorMessages.TooManyRequests,
    Exception? innerException = null
) : VairasBaseException(message, innerException);
