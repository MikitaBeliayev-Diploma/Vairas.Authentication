namespace Vairas.Authentication.Domain.Exceptions;

/// <summary>The request is well formed but violates a business rule.</summary>
public sealed class UnprocessableEntityException(
    string message = ErrorMessages.BusinessRuleRejected,
    Exception? innerException = null
) : VairasBaseException(message, innerException);
