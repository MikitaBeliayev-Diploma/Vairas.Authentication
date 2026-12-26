namespace Vairas.Authentication.Business.Interfaces;

public interface IVerifiedEmailService
{
    Task<VerifiedEmailDto> ReadAsync(Guid identityId, CancellationToken ct);
}
