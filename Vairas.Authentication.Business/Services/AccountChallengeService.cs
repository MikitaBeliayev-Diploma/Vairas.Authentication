namespace Vairas.Authentication.Business.Services;

/// <summary>Emailed one-time links: verifying the login address and resetting a forgotten password.</summary>
public sealed class AccountChallengeService(
    IUnitOfWork unitOfWork,
    IIdentityRepository identities,
    ISessionRepository sessions,
    IAccountChallengeRepository challenges,
    ISecurityEventRepository events,
    IChallengeIssuanceService challengeIssuance,
    ISessionLifecycleService sessionLifecycle,
    IPasswordHasher passwords,
    IAccountThrottle throttle,
    TimeProvider clock
) : IAccountChallengeService
{
    /// <summary>
    /// Queues a letter when the account may get one. The caller cannot tell whether that happened, so the request
    /// does not reveal whether an address is registered.
    /// </summary>
    public async Task RequestAsync(RequestChallengeCommand command, AuditContext audit, CancellationToken ct)
    {
        var email = CredentialValidator.NormalizeEmail(command.Email);
        throttle.Check(email, ThrottledOperations.Challenge);

        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        await unitOfWork.LockAsync(LockKeys.Email(email), ct);
        var found = await identities.FindByLoginEmailAsync(email, ct);
        if (found is { IsEnabled: true })
        {
            await unitOfWork.LockIdentityAsync(found.IdentityId, ct);
            // Read again under the identity lock: a password reset may have changed the revision meanwhile.
            var identity = (await identities.FindByIdAsync(found.IdentityId, ct))!;
            var now = clock.GetDatabaseNow();
            if (await MayReceiveAsync(identity, command.Purpose, ct))
            {
                await challengeIssuance.IssueAsync(identity, command.Purpose, now, ct);
                events.Add(
                    audit.ToSecurityEvent(
                        SecurityEventTypes.ChallengeRequested,
                        SecurityOutcomes.Accepted,
                        now,
                        identity.IdentityId
                    )
                );
            }
        }

        await unitOfWork.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
    }

    public async Task CompleteAsync(CompleteChallengeCommand command, AuditContext audit, CancellationToken ct)
    {
        CredentialValidator.ValidateSecret(command.ChallengeToken);
        if (command.NewPassword is not null)
        {
            CredentialValidator.ValidatePassword(command.NewPassword, creating: true);
        }

        var newPasswordHash = command.NewPassword is null ? null : passwords.Hash(command.NewPassword);
        var secretDigest = OpaqueSecret.Digest(command.ChallengeToken);

        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        var found = await challenges.FindBySecretDigestAsync(secretDigest, ct) ?? throw new UnauthorizedException();
        await unitOfWork.LockIdentityAsync(found.IdentityId, ct);
        // Read again under the identity lock: another request may have consumed or replaced the challenge.
        var challenge = (await challenges.FindBySecretDigestAsync(secretDigest, ct))!;
        var identity = await identities.FindByIdAsync(challenge.IdentityId, ct);
        var now = clock.GetDatabaseNow();
        if (identity is null || !challenge.IsUsableBy(identity, now))
        {
            throw new UnauthorizedException();
        }

        if (challenge.Purpose == ChallengePurpose.VerifyEmail)
        {
            if (command.NewPassword is not null)
            {
                throw new BadRequestException();
            }

            identity.VerifyEmail(now);
        }
        else
        {
            await ResetPasswordAsync(identity, challenge, newPasswordHash, now, ct);
        }

        challenge.Consume(now);
        events.Add(
            audit.ToSecurityEvent(challenge.Purpose.ToString(), SecurityOutcomes.Succeeded, now, identity.IdentityId)
        );
        await unitOfWork.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
    }

    /// <summary>A verification letter goes to an unverified address; a reset letter to an account that has a password.</summary>
    private async Task<bool> MayReceiveAsync(Identity identity, ChallengePurpose purpose, CancellationToken ct)
    {
        var credential = await identities.FindCredentialAsync(identity.IdentityId, ct);
        if (!identity.IsEnabled)
        {
            return false;
        }

        return purpose == ChallengePurpose.VerifyEmail ? !identity.HasVerifiedEmail : credential is not null;
    }

    /// <summary>
    /// A new password ends everything that relied on the old one: every session of the identity is revoked and
    /// every other open challenge is invalidated.
    /// </summary>
    private async Task ResetPasswordAsync(
        Identity identity,
        AccountChallenge challenge,
        string? newPasswordHash,
        DateTimeOffset now,
        CancellationToken ct
    )
    {
        if (newPasswordHash is null)
        {
            throw new BadRequestException();
        }

        var credential = await identities.FindCredentialAsync(identity.IdentityId, ct)
            ?? throw new UnauthorizedException();
        credential.Change(newPasswordHash, now);
        identity.AdvanceCredentialRevision();

        foreach (var session in await sessions.FindByIdentityIdAsync(identity.IdentityId, ct))
        {
            await sessionLifecycle.RevokeAsync(session, RevocationReason.PasswordReset, now, ct);
        }

        foreach (var purpose in Enum.GetValues<ChallengePurpose>())
        {
            foreach (var other in await challenges.FindOpenAsync(identity.IdentityId, purpose, ct))
            {
                if (other.ChallengeId != challenge.ChallengeId && other.ConsumedAt is null)
                {
                    other.Invalidate(now);
                }
            }
        }
    }
}
