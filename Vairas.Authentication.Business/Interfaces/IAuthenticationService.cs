namespace Vairas.Authentication.Business.Interfaces;

public interface IAuthenticationService
{
    Task RegisterAsync(RegisterCommand command, AuditContext audit, CancellationToken ct);
    Task<TokenPairDto> LoginAsync(LoginCommand command, AuditContext audit, CancellationToken ct);
    Task<TokenPairDto> RefreshAsync(RefreshSessionCommand command, AuditContext audit, CancellationToken ct);
    Task<SessionValidationDto> ValidateSessionAsync(ValidateSessionCommand command, CancellationToken ct);
    Task<SessionRevocationDto> RevokeSessionAsync(
        RevokeSessionCommand command,
        UserActor actor,
        AuditContext audit,
        CancellationToken ct
    );
}
