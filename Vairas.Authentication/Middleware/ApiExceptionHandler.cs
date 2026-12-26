namespace Vairas.Authentication.Middleware;

public sealed class ApiExceptionHandler(ILogger<ApiExceptionHandler> logger) : IExceptionHandler
{
    public async ValueTask<bool> TryHandleAsync(
        HttpContext http,
        Exception exception,
        CancellationToken cancellationToken
    )
    {
        // A client that went away is not a server failure; there is nobody to answer.
        if (exception is OperationCanceledException && http.RequestAborted.IsCancellationRequested)
        {
            return true;
        }

        var (status, code, title) = exception switch
        {
            VairasBaseException e => (e.ToStatusCode(), e.ToErrorCode(), e.Message),
            BadHttpRequestException => (
                StatusCodes.Status400BadRequest,
                ApiErrorCodes.ValidationFailed,
                ApiConstants.RequestInvalidTitle
            ),
            _ => (
                StatusCodes.Status500InternalServerError,
                ApiErrorCodes.InternalError,
                ApiConstants.UnexpectedErrorTitle
            ),
        };
        // The whole exception goes to the log; the client only ever sees the status, the code and the title.
        logger.Log(
            status >= 500 ? LogLevel.Error : LogLevel.Warning,
            exception,
            "Request failed: {Code}, correlation {CorrelationId}",
            code,
            CorrelationMiddleware.GetId(http)
        );

        if (http.Items[ApiConstants.TokenExchangeItemKey] is true && status < 500)
        {
            await WriteOAuthErrorAsync(http, exception, status, code, cancellationToken);
            return true;
        }

        if (status == StatusCodes.Status401Unauthorized)
        {
            http.Response.Headers.WWWAuthenticate = SecurityConstants.BearerScheme;
        }

        if (status == StatusCodes.Status429TooManyRequests)
        {
            http.Response.Headers.RetryAfter = ApiConstants.RetryAfterSeconds;
        }

        await http.WriteProblemAsync(status, code, title);
        return true;
    }

    /// <summary>
    /// A refused token exchange is answered as RFC 6749 prescribes, with the reason in the <c>error</c> field;
    /// the description never says more than that the exchange is not permitted.
    /// </summary>
    private static Task WriteOAuthErrorAsync(
        HttpContext http,
        Exception exception,
        int status,
        string code,
        CancellationToken ct
    )
    {
        http.Response.StatusCode = status;
        http.Response.Headers.CacheControl = ApiConstants.NoStore;
        http.Response.Headers.Pragma = ApiConstants.NoCache;
        return http.Response.WriteAsJsonAsync(
            new
            {
                error = exception.ToOAuthError(status),
                error_description = ApiConstants.TokenExchangeNotPermittedTitle,
                code,
                correlationId = CorrelationMiddleware.GetId(http),
            },
            ct
        );
    }
}
