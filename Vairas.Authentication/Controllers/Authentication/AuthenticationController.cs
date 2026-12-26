namespace Vairas.Authentication.Controllers.Authentication;

[Route("api/v1/auth"), EnableRateLimiting(RateLimitPolicies.Public)]
[
    ProducesResponseType<ProblemDetails>(400),
    ProducesResponseType<ProblemDetails>(401),
    ProducesResponseType<ProblemDetails>(403)
]
[
    ProducesResponseType<ProblemDetails>(409),
    ProducesResponseType<ProblemDetails>(429),
    ProducesResponseType<ProblemDetails>(503)
]
public sealed class AuthenticationController(
    IAuthenticationService authentication,
    IAccountChallengeService challenges,
    IOidcSignInService oidc,
    AuthOptions settings
) : VairasApiBaseController
{
    /// <summary>Register credentials and queue email verification without disclosing account existence.</summary>
    [HttpPost("registrations"), AllowAnonymous, ProducesResponseType<AcceptedResponse>(202)]
    public async Task<ActionResult<AcceptedResponse>> Register(CredentialsRequest request, CancellationToken ct)
    {
        await authentication.RegisterAsync(request.ToRegisterCommand(), Audit, ct);
        return StatusCode(StatusCodes.Status202Accepted, new AcceptedResponse());
    }

    /// <summary>Authenticate a verified local password and create a session.</summary>
    [HttpPost("login"), AllowAnonymous, ProducesResponseType<TokenPairResponse>(200)]
    public async Task<TokenPairResponse> Login(CredentialsRequest request, CancellationToken ct)
    {
        return (await authentication.LoginAsync(request.ToLoginCommand(), Audit, ct)).ToResponse();
    }

    /// <summary>Rotate a refresh credential once; detected reuse revokes the session.</summary>
    [HttpPost("refresh"), AllowAnonymous, ProducesResponseType<TokenPairResponse>(200)]
    public async Task<TokenPairResponse> Refresh(RefreshRequest request, CancellationToken ct)
    {
        return (await authentication.RefreshAsync(request.ToCommand(), Audit, ct)).ToResponse();
    }

    /// <summary>Queue a purpose-bound email challenge, returning a generic acknowledgment.</summary>
    [HttpPost("challenges"), AllowAnonymous, ProducesResponseType<AcceptedResponse>(202)]
    public async Task<ActionResult<AcceptedResponse>> Challenge(ChallengeRequest request, CancellationToken ct)
    {
        await challenges.RequestAsync(request.ToCommand(), Audit, ct);
        return StatusCode(StatusCodes.Status202Accepted, new AcceptedResponse());
    }

    /// <summary>Consume a one-time challenge; password resets revoke all sessions.</summary>
    [HttpPost("challenges/completion"), AllowAnonymous, ProducesResponseType<AcceptedResponse>(200)]
    public async Task<AcceptedResponse> Complete(ChallengeCompletionRequest request, CancellationToken ct)
    {
        await challenges.CompleteAsync(request.ToCommand(), Audit, ct);
        return new AcceptedResponse();
    }

    /// <summary>Begin a configured external OIDC login or an authenticated explicit link.</summary>
    [HttpPost("oidc/requests"), AllowAnonymous, ProducesResponseType<OidcRedirectResponse>(200)]
    public async Task<OidcRedirectResponse> BeginOidc(OidcStartRequest request, CancellationToken ct)
    {
        var browserSecret = OpaqueSecret.Generate();
        var command = request.ToCommand(browserSecret);
        var actor = command.Purpose == OidcPurpose.Link ? await AuthenticateUserAsync() : null;

        var started = await oidc.BeginAsync(command, actor, ct);

        // The cookie proves that the callback comes from the browser that started the sign-in.
        Response.Cookies.Append(
            OidcCookie.NameFor(started.State),
            browserSecret,
            OidcCookie.CreateOptions(settings.OidcCookieSameSite, AuthLifetimes.OidcRequest)
        );
        return started.ToResponse();
    }

    /// <summary>Complete the single-use browser-bound OIDC exchange.</summary>
    [HttpPost("oidc/callback"), AllowAnonymous, ProducesResponseType<TokenPairResponse>(200)]
    public async Task<TokenPairResponse> CompleteOidc(OidcCallbackRequest request, CancellationToken ct)
    {
        CredentialValidator.ValidateSecret(request.State);
        var cookieName = OidcCookie.NameFor(request.State);
        var browserSecret = Request.Cookies[cookieName] ?? throw new UnauthorizedException();
        Response.Cookies.Delete(cookieName, OidcCookie.CreateOptions(settings.OidcCookieSameSite));

        return (await oidc.CompleteAsync(request.ToCommand(browserSecret), Audit, ct)).ToResponse();
    }

    /// <summary>Revoke an owned session using a stable idempotency key.</summary>
    [
        HttpPost("sessions/{sessionId:guid}/revocation"),
        Authorize(AuthenticationSchemes = SecurityConstants.UserScheme),
        ProducesResponseType<SessionRevocationResponse>(200)
    ]
    public async Task<SessionRevocationResponse> Revoke(
        Guid sessionId,
        [FromHeader(Name = ApiConstants.IdempotencyKeyHeader)] Guid operationId,
        CancellationToken ct
    )
    {
        var command = new RevokeSessionCommand(sessionId, operationId);
        return (await authentication.RevokeSessionAsync(command, Actor, Audit, ct)).ToResponse();
    }

    /// <summary>The endpoint is anonymous, so the user token is checked here, only when linking needs it.</summary>
    private async Task<UserActor> AuthenticateUserAsync()
    {
        var user = await HttpContext.AuthenticateAsync(SecurityConstants.UserScheme);
        if (!user.Succeeded || user.Principal is null)
        {
            throw new UnauthorizedException();
        }

        return ActorClaims.ReadUserActor(user.Principal);
    }
}
