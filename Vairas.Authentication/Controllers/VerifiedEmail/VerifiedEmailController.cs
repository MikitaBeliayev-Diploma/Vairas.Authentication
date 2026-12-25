namespace Vairas.Authentication.Controllers.VerifiedEmail;

[
    Route("internal/v1/identities/{identityId:guid}/verified-email"),
    Authorize(Policy = AuthorizationPolicies.IdentityContactRead)
]
public sealed class VerifiedEmailController(IVerifiedEmailService service) : VairasApiBaseController
{
    /// <summary>Read a short-lived verified-login-email decision for an authorized Notifications workload.</summary>
    [HttpGet(Name = "getVerifiedNotificationEmail")]
    public async Task<VerifiedEmailResponse> Read(Guid identityId, CancellationToken ct)
    {
        return (await service.ReadAsync(identityId, ct)).ToResponse();
    }
}
