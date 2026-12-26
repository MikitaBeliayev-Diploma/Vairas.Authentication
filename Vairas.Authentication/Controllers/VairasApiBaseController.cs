namespace Vairas.Authentication.Controllers;

/// <summary>
/// Common HTTP-level contract for MVC controllers: automatic model validation (converted to the VALIDATION_FAILED
/// problem by ExceptionHandlingConfiguration), binding-source inference and the helpers every controller shares.
/// Authorization stays on each controller.
/// </summary>
[ApiController]
public abstract class VairasApiBaseController : ControllerBase
{
    /// <summary>Ties the security events written while serving this request together.</summary>
    protected AuditContext Audit => CorrelationMiddleware.GetAuditContext(HttpContext);

    /// <summary>The signed-in caller. Only for actions that require a user token.</summary>
    protected UserActor Actor => ActorClaims.ReadUserActor(User);
}
