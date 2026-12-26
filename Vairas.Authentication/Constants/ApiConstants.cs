namespace Vairas.Authentication.Constants;

/// <summary>Names that are part of the HTTP contract: headers, paths, problem fields and the texts of problem responses.</summary>
public static class ApiConstants
{
    public const string IdempotencyKeyHeader = "Idempotency-Key";
    public const string CorrelationIdHeader = "X-Correlation-ID";
    public const string OriginHeader = "Origin";

    /// <summary>Routes under this prefix are called by browsers; their answers are never cached.</summary>
    public const string PublicAuthPathPrefix = "/api/v1/auth";
    public const string TokenPath = "/connect/token";
    public const string JwksPath = "/.well-known/jwks.json";

    public const string NoStore = "no-store";
    public const string NoCache = "no-cache";
    public const string JwksCacheControl = "public,max-age=60";
    public const string RetryAfterSeconds = "60";

    public const string ProblemContentType = "application/problem+json";
    public const string ProblemTypeFormat = "https://httpstatuses.com/{0}";
    public const string ProblemCodeField = "code";
    public const string ProblemCorrelationIdField = "correlationId";

    public const string RequestInvalidTitle = "The request is invalid.";
    public const string RequestNotProcessedTitle = "The request could not be processed.";
    public const string UnexpectedErrorTitle = "The request could not be completed.";
    public const string AuthenticationRequiredTitle = "Authentication required.";
    public const string AccessDeniedTitle = "Access denied.";
    public const string TooManyRequestsTitle = "Try again later.";
    public const string TlsRequiredTitle = "HTTPS is required.";
    public const string OriginNotAllowedTitle = "The browser origin is not permitted.";
    public const string TokenExchangeNotPermittedTitle = "The requested token exchange is not permitted.";

    /// <summary>Marks a request as a token exchange, whose errors are answered in the OAuth format.</summary>
    public const string TokenExchangeItemKey = "Vairas.TokenExchange";

    /// <summary>The name of the browser cookie of a started external sign-in begins with this.</summary>
    public const string OidcCookiePrefix = "__Host-vairas-oidc-";
}
