namespace Vairas.Authentication.Business.Services;

public sealed class ChallengeIssuanceService(
    IAccountChallengeRepository challenges,
    IUnitOfWork unitOfWork,
    ISecretProtector protection
) : IChallengeIssuanceService
{
    public async Task IssueAsync(Identity identity, ChallengePurpose purpose, DateTimeOffset now, CancellationToken ct)
    {
        if (await InvalidateOpenChallengesAsync(identity.IdentityId, purpose, now, ct))
        {
            // The database allows one open challenge per identity and purpose. The old one has to be written as
            // invalidated before its successor is inserted, and one save does not guarantee that order.
            await unitOfWork.SaveChangesAsync(ct);
        }

        var secret = OpaqueSecret.Generate();
        var lifetime =
            purpose == ChallengePurpose.VerifyEmail ? AuthLifetimes.EmailVerification : AuthLifetimes.PasswordReset;
        var challenge = new AccountChallenge
        {
            ChallengeId = Guid.NewGuid(),
            IdentityId = identity.IdentityId,
            Purpose = purpose,
            LoginEmail = identity.LoginEmail!,
            CredentialRevision = identity.CredentialRevision,
            SecretDigest = OpaqueSecret.Digest(secret),
            CreatedAt = now,
            ExpiresAt = now.Add(lifetime),
        };
        challenges.Add(challenge);

        var mail = new ChallengeMail(identity.LoginEmail!, purpose, secret);
        challenges.Add(
            new ChallengeDelivery
            {
                DeliveryId = Guid.NewGuid(),
                ChallengeId = challenge.ChallengeId,
                ProtectedPayload = protection.Protect(ProtectionPurposes.Mail, JsonSerializer.Serialize(mail)),
                CreatedAt = now,
                NextAttemptAt = now,
                ExpiresAt = challenge.ExpiresAt,
            }
        );
    }

    /// <summary>The letters of an invalidated challenge that have not left yet are never sent.</summary>
    private async Task<bool> InvalidateOpenChallengesAsync(
        Guid identityId,
        ChallengePurpose purpose,
        DateTimeOffset now,
        CancellationToken ct
    )
    {
        var invalidated = false;
        foreach (var previous in await challenges.FindOpenAsync(identityId, purpose, ct))
        {
            if (!previous.IsOpen)
            {
                continue;
            }

            previous.Invalidate(now);
            invalidated = true;
            foreach (var delivery in await challenges.FindDeliveriesAsync(previous.ChallengeId, ct))
            {
                if (delivery.Status == DeliveryStatus.Pending)
                {
                    delivery.Supersede();
                }
            }
        }

        return invalidated;
    }
}
