namespace Vairas.Authentication.Domain.Constants;

/// <summary>
/// Messages of the expected errors. They are shown to clients, so they never say whether an account exists or why
/// exactly a credential was refused.
/// </summary>
public static class ErrorMessages
{
    public const string AccessDenied = "Access denied.";
    public const string AuthenticationFailed = "Authentication could not be completed.";
    public const string BusinessRuleRejected = "The command violates a business rule.";
    public const string DependencyUnavailable = "An authoritative dependency is unavailable.";
    public const string IssuerNotConfigured = "The external issuer is not configured.";
    public const string NotFound = "Resource not found.";
    public const string OperationConflict = "The operation conflicts with its previous binding.";
    public const string RequestNotValid = "The request is invalid.";
    public const string ScopesNotPermitted = "The requested scopes are not permitted.";
    public const string SessionNotFound = "The session was not found.";
    public const string TooManyRequests = "Try again later.";
}
