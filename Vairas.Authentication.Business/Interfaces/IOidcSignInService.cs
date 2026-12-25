namespace Vairas.Authentication.Business.Interfaces;

public interface IOidcSignInService
{
    /// <param name="actor">The signed-in caller; required to link an external account.</param>
    Task<OidcStartDto> BeginAsync(BeginOidcCommand command, UserActor? actor, CancellationToken ct);
    Task<TokenPairDto> CompleteAsync(CompleteOidcCommand command, AuditContext audit, CancellationToken ct);
}
