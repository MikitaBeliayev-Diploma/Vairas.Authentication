namespace Vairas.Authentication.Business.Interfaces;

public interface IAccountChallengeService
{
    Task RequestAsync(RequestChallengeCommand command, AuditContext audit, CancellationToken ct);
    Task CompleteAsync(CompleteChallengeCommand command, AuditContext audit, CancellationToken ct);
}
