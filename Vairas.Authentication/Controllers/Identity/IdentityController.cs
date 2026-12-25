namespace Vairas.Authentication.Controllers.Identity;

public sealed class IdentityController(
    IAuthenticationService authentication,
    IWorkloadTokenService workloadTokens,
    TokenExchange exchange,
    SigningKeys keys,
    AuthOptions options
) : VairasApiBaseController
{
    // The form fields a token exchange may carry. Anything else, or a field sent twice, is refused.
    private static readonly string[] ExchangeFormFields =
    [
        "grant_type",
        "client_id",
        "client_secret",
        "subject_token",
        "subject_token_type",
        "requested_token_type",
        "resource",
        "scope",
        "school_id",
        "lesson_action",
    ];

    /// <summary>Obtain a scoped workload token for an allowlisted service client.</summary>
    [
        HttpPost("connect/token"),
        AllowAnonymous,
        EnableRateLimiting(RateLimitPolicies.Token),
        Consumes("application/x-www-form-urlencoded")
    ]
    [RequestSizeLimit(24576)]
    [
        ProducesResponseType<WorkloadTokenResponse>(200),
        ProducesResponseType<ProblemDetails>(400),
        ProducesResponseType<ProblemDetails>(401)
    ]
    public async Task<WorkloadTokenResponse> Token([FromForm] WorkloadTokenRequest request, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        Response.Headers.CacheControl = ApiConstants.NoStore;
        Response.Headers.Pragma = ApiConstants.NoCache;
        if (request.GrantType != ReadPreviewDelegation.Grant)
        {
            return workloadTokens
                .Issue(request.GrantType, request.ClientId, request.ClientSecret, request.Scope)
                .ToResponse();
        }

        // From here on errors are answered in the OAuth format (see ApiExceptionHandler).
        HttpContext.Items[ApiConstants.TokenExchangeItemKey] = true;
        var form = await Request.ReadFormAsync(ct);
        if (
            form.Any(field => !ExchangeFormFields.Contains(field.Key, StringComparer.Ordinal) || field.Value.Count != 1)
        )
        {
            throw new BadRequestException();
        }

        return (await exchange.IssueAsync(request.ToExchangeCommand(), ct)).ToResponse();
    }

    /// <summary>Validate current Authentication admission for an exact identity/session pair.</summary>
    [HttpPost("internal/v1/sessions/validate"), Authorize(Policy = AuthorizationPolicies.IdentityValidate)]
    [
        ProducesResponseType<SessionValidationResponse>(200),
        ProducesResponseType<ProblemDetails>(401),
        ProducesResponseType<ProblemDetails>(403),
        ProducesResponseType<ProblemDetails>(503)
    ]
    public async Task<SessionValidationResponse> Validate(SessionValidationRequest request, CancellationToken ct)
    {
        return (await authentication.ValidateSessionAsync(request.ToCommand(), ct)).ToResponse();
    }

    /// <summary>Return the issuer metadata required by JWT resource servers.</summary>
    [HttpGet(".well-known/openid-configuration"), AllowAnonymous, ProducesResponseType(200)]
    public object Discovery(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var issuer = options.Issuer.TrimEnd('/');
        return new
        {
            issuer = options.Issuer,
            jwks_uri = issuer + ApiConstants.JwksPath,
            token_endpoint = issuer + ApiConstants.TokenPath,
            grant_types_supported = options.Delegation.Enabled
                ? new[] { SecurityConstants.ClientCredentialsGrant, ReadPreviewDelegation.Grant }
                : new[] { SecurityConstants.ClientCredentialsGrant },
            token_endpoint_auth_methods_supported = new[] { SecurityConstants.ClientSecretPostMethod },
        };
    }

    /// <summary>Return current and previous public RSA signing keys.</summary>
    [HttpGet(".well-known/jwks.json"), AllowAnonymous, ProducesResponseType(200)]
    public object Jwks(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        Response.Headers.CacheControl = ApiConstants.JwksCacheControl;
        return keys.PublicJwks();
    }
}
