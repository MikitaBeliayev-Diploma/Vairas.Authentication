namespace Vairas.Authentication.Middleware;

public sealed class CorrelationMiddleware(RequestDelegate next, ILogger<CorrelationMiddleware> logger)
{
    public const string ItemKey = "Vairas.CorrelationId";
    private const string AuditItemKey = "Vairas.SecurityCorrelationId";
    private const int MaxLength = 128;

    public static string GetId(HttpContext http)
    {
        return http.Items[ItemKey]?.ToString() ?? http.TraceIdentifier;
    }

    /// <summary>The identifier the security events of this request are written with; always a GUID.</summary>
    public static AuditContext GetAuditContext(HttpContext http)
    {
        return new((Guid)http.Items[AuditItemKey]!);
    }

    public async Task InvokeAsync(HttpContext http)
    {
        var supplied = http.Request.Headers[ApiConstants.CorrelationIdHeader].ToString();
        var id = IsSafe(supplied) ? supplied : Guid.NewGuid().ToString("D");
        // The audit log stores a GUID. A caller's value is used when it is one; otherwise the events of this
        // request get an identifier of their own.
        var auditId = Guid.TryParse(id, out var parsed) && parsed != Guid.Empty ? parsed : Guid.NewGuid();
        http.Items[ItemKey] = id;
        http.Items[AuditItemKey] = auditId;
        http.Response.Headers[ApiConstants.CorrelationIdHeader] = id;
        using var scope = logger.BeginScope(
            new Dictionary<string, object> { ["CorrelationId"] = id, ["SecurityCorrelationId"] = auditId }
        );
        if (
            http.Request.Path.StartsWithSegments(ApiConstants.PublicAuthPathPrefix)
            || http.Request.Path == ApiConstants.TokenPath
        )
        {
            http.Response.Headers.CacheControl = ApiConstants.NoStore;
            http.Response.Headers.Pragma = ApiConstants.NoCache;
        }

        await next(http);
        logger.LogInformation(
            "{Method} {Path} completed with {StatusCode}",
            http.Request.Method,
            http.Request.Path.Value,
            http.Response.StatusCode
        );
    }

    /// <summary>A caller's identifier is echoed and logged, so only a short value of harmless characters is kept.</summary>
    private static bool IsSafe(string value)
    {
        return value.Length is > 0 and <= MaxLength
            && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or ':' or '/' or '-');
    }
}
