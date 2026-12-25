namespace Vairas.Authentication.Utils;

public static class HttpContextExtensions
{
    /// <summary>
    /// Writes a problem response in the one format the service uses. Needed outside the exception handler too:
    /// authentication challenges, the request guard and bare status codes never pass through an exception.
    /// </summary>
    public static Task WriteProblemAsync(this HttpContext http, int status, string code, string title)
    {
        var problem = new ProblemDetails
        {
            Status = status,
            Title = title,
            Type = string.Format(CultureInfo.InvariantCulture, ApiConstants.ProblemTypeFormat, status),
            Instance = http.Request.Path,
        };
        problem.Extensions[ApiConstants.ProblemCodeField] = code;
        problem.Extensions[ApiConstants.ProblemCorrelationIdField] = CorrelationMiddleware.GetId(http);
        http.Response.StatusCode = status;
        return http.Response.WriteAsJsonAsync(
            problem,
            options: null,
            contentType: ApiConstants.ProblemContentType,
            cancellationToken: http.RequestAborted
        );
    }
}
