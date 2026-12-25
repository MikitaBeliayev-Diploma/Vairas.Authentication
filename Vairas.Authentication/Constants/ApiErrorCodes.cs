namespace Vairas.Authentication.Constants;

/// <summary>
/// Machine-readable codes returned in the <c>code</c> field of a problem response. A code is chosen from the type
/// of the failure (see <c>ExceptionExtensions</c>); no other layer knows these values.
/// </summary>
public static class ApiErrorCodes
{
    public const string AccessDenied = "ACCESS_DENIED";

    /// <summary>The credentials, the token or the session were refused.</summary>
    public const string AuthenticationFailed = "AUTHENTICATION_FAILED";

    /// <summary>No acceptable bearer token was presented.</summary>
    public const string AuthenticationRequired = "AUTHENTICATION_REQUIRED";
    public const string BusinessRuleRejected = "BUSINESS_RULE_REJECTED";
    public const string DependencyUnavailable = "DEPENDENCY_UNAVAILABLE";
    public const string HttpError = "HTTP_ERROR";
    public const string InternalError = "INTERNAL_ERROR";
    public const string NotFound = "NOT_FOUND";
    public const string OperationConflict = "OPERATION_CONFLICT";
    public const string OriginNotAllowed = "ORIGIN_NOT_ALLOWED";
    public const string RateLimited = "RATE_LIMITED";
    public const string TlsRequired = "TLS_REQUIRED";
    public const string ValidationFailed = "VALIDATION_FAILED";

    // Refusals of a token exchange; see TokenExchangeError.
    public const string InvalidGrant = "INVALID_GRANT";
    public const string InvalidScope = "INVALID_SCOPE";
    public const string InvalidTarget = "INVALID_TARGET";
    public const string UnsupportedGrantType = "UNSUPPORTED_GRANT_TYPE";
}
