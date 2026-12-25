namespace Vairas.Authentication.Business.Services;

public sealed class VerifiedEmailService(IUnitOfWork unitOfWork, IIdentityRepository identities, TimeProvider clock)
    : IVerifiedEmailService
{
    public async Task<VerifiedEmailDto> ReadAsync(Guid identityId, CancellationToken ct)
    {
        if (identityId == Guid.Empty)
        {
            throw new BadRequestException();
        }

        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        var identity = await identities.FindByIdAsync(identityId, ct);
        var now = clock.GetUtcNow();
        var eligible =
            identity is { IsEnabled: true, EmailVerifiedAt: not null, LoginEmail: not null }
            && identity.EmailVerifiedAt <= now;
        // The revision changes whenever anything the answer depends on changes, so a caller can tell a new answer
        // from the one it already has.
        var revision = OpaqueSecret.Digest(
            $"{identityId:D}|{identity?.LoginEmail}|{identity?.EmailVerifiedAt:O}|{identity?.SecurityState}"
        );
        return new(
            identityId,
            eligible,
            eligible ? identity!.LoginEmail : null,
            revision,
            now.Add(AuthLifetimes.Admission)
        );
    }
}
