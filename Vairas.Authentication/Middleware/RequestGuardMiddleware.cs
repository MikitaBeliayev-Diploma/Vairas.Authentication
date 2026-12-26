namespace Vairas.Authentication.Middleware;

/// <summary>Rejects plain-HTTP requests from non-loopback callers and cross-origin auth POSTs from unlisted browser origins.</summary>
public sealed class RequestGuardMiddleware(RequestDelegate next, AuthOptions auth)
{
    public async Task InvokeAsync(HttpContext http)
    {
        if (
            !http.Request.IsHttps
            && (http.Connection.RemoteIpAddress is null || !IPAddress.IsLoopback(http.Connection.RemoteIpAddress))
        )
        {
            await http.WriteProblemAsync(
                StatusCodes.Status403Forbidden,
                ApiErrorCodes.TlsRequired,
                ApiConstants.TlsRequiredTitle
            );
            return;
        }

        if (
            HttpMethods.IsPost(http.Request.Method)
            && http.Request.Path.StartsWithSegments(ApiConstants.PublicAuthPathPrefix)
            && http.Request.Headers.TryGetValue(ApiConstants.OriginHeader, out var origin)
            && !auth.BrowserOrigins.Contains(origin.ToString(), StringComparer.Ordinal)
        )
        {
            await http.WriteProblemAsync(
                StatusCodes.Status403Forbidden,
                ApiErrorCodes.OriginNotAllowed,
                ApiConstants.OriginNotAllowedTitle
            );
            return;
        }

        await next(http);
    }
}
