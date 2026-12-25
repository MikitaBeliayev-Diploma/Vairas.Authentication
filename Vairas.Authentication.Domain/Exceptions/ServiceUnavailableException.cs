namespace Vairas.Authentication.Domain.Exceptions;

/// <summary>Something the operation depends on (an identity provider, a key, the key ring) is unavailable.</summary>
public sealed class ServiceUnavailableException(
    string message = ErrorMessages.DependencyUnavailable,
    Exception? innerException = null
) : VairasBaseException(message, innerException);
