namespace Vairas.Authentication.Utils;

/// <summary>What an expected error means over HTTP. One status and one code per exception type; the message says what exactly happened.</summary>
public static class ExceptionExtensions
{
    public static int ToStatusCode(this VairasBaseException exception)
    {
        return exception switch
        {
            BadRequestException => StatusCodes.Status400BadRequest,
            TokenExchangeException => StatusCodes.Status400BadRequest,
            UnauthorizedException => StatusCodes.Status401Unauthorized,
            ForbiddenException => StatusCodes.Status403Forbidden,
            NotFoundException => StatusCodes.Status404NotFound,
            ConflictException => StatusCodes.Status409Conflict,
            UnprocessableEntityException => StatusCodes.Status422UnprocessableEntity,
            TooManyRequestsException => StatusCodes.Status429TooManyRequests,
            ServiceUnavailableException => StatusCodes.Status503ServiceUnavailable,
            _ => StatusCodes.Status500InternalServerError,
        };
    }

    public static string ToErrorCode(this VairasBaseException exception)
    {
        return exception switch
        {
            BadRequestException => ApiErrorCodes.ValidationFailed,
            TokenExchangeException e => e.Error.ToErrorCode(),
            UnauthorizedException => ApiErrorCodes.AuthenticationFailed,
            ForbiddenException => ApiErrorCodes.AccessDenied,
            NotFoundException => ApiErrorCodes.NotFound,
            ConflictException => ApiErrorCodes.OperationConflict,
            UnprocessableEntityException => ApiErrorCodes.BusinessRuleRejected,
            TooManyRequestsException => ApiErrorCodes.RateLimited,
            ServiceUnavailableException => ApiErrorCodes.DependencyUnavailable,
            _ => ApiErrorCodes.InternalError,
        };
    }

    /// <summary>
    /// The <c>error</c> value of an OAuth error response. An unknown client or a wrong secret is always
    /// <c>invalid_client</c>; a malformed request is <c>invalid_request</c>; everything else that is not a named
    /// reason of the exchange is reported as <c>invalid_grant</c>.
    /// </summary>
    public static string ToOAuthError(this Exception exception, int status)
    {
        if (status == StatusCodes.Status401Unauthorized)
        {
            return OAuthErrors.InvalidClient;
        }

        return exception switch
        {
            TokenExchangeException e => e.Error.ToOAuthError(),
            BadRequestException or BadHttpRequestException => OAuthErrors.InvalidRequest,
            _ => OAuthErrors.InvalidGrant,
        };
    }

    private static string ToErrorCode(this TokenExchangeError error)
    {
        return error switch
        {
            TokenExchangeError.InvalidScope => ApiErrorCodes.InvalidScope,
            TokenExchangeError.InvalidTarget => ApiErrorCodes.InvalidTarget,
            TokenExchangeError.UnsupportedGrantType => ApiErrorCodes.UnsupportedGrantType,
            _ => ApiErrorCodes.InvalidGrant,
        };
    }

    private static string ToOAuthError(this TokenExchangeError error)
    {
        return error switch
        {
            TokenExchangeError.InvalidScope => OAuthErrors.InvalidScope,
            TokenExchangeError.InvalidTarget => OAuthErrors.InvalidTarget,
            TokenExchangeError.UnsupportedGrantType => OAuthErrors.UnsupportedGrantType,
            _ => OAuthErrors.InvalidGrant,
        };
    }
}
