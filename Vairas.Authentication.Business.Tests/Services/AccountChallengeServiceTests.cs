namespace Vairas.Authentication.Business.Tests.Services;

[TestFixture, Category("Unit")]
public sealed class AccountChallengeServiceTests : ServiceTestBase
{
    private AccountChallengeService service = null!;

    [SetUp]
    public void CreateService()
    {
        service = new(
            UnitOfWork.Object,
            IdentityRepository.Object,
            SessionRepository.Object,
            ChallengeRepository.Object,
            EventRepository.Object,
            ChallengeIssuance,
            SessionLifecycle,
            Passwords.Object,
            Throttle.Object,
            Clock
        );
    }

    [Test]
    public async Task ReplacementChallengeInvalidatesOldTokenAndClearsOnlyPendingDeliverySecrets()
    {
        var identity = GivenIdentity(false);
        var old = GivenChallenge(identity);
        Deliveries.Add(
            new ChallengeDelivery
            {
                ChallengeId = old.ChallengeId,
                DeliveryId = Guid.NewGuid(),
                ProtectedPayload = "pending-secret",
            }
        );
        Deliveries.Add(
            new ChallengeDelivery
            {
                ChallengeId = old.ChallengeId,
                DeliveryId = Guid.NewGuid(),
                Status = DeliveryStatus.Sent,
                ProtectedPayload = "sent-secret",
            }
        );
        await service.RequestAsync(new(Email, ChallengePurpose.VerifyEmail), Audit, default);
        Assert.Multiple(() =>
        {
            Assert.That(old.InvalidatedAt, Is.EqualTo(Now));
            Assert.That(Deliveries.Single(x => x.Status == DeliveryStatus.Superseded).ProtectedPayload, Is.Null);
            Assert.That(
                Deliveries.Single(x => x.Status == DeliveryStatus.Sent).ProtectedPayload,
                Is.EqualTo("sent-secret")
            );
            Assert.That(Challenges, Has.Count.EqualTo(2));
        });
        VerifyEvent("ChallengeRequested", "Accepted");
    }

    // The database allows one open challenge per identity and purpose, so the old one is written as invalidated
    // before its successor is added.
    [Test]
    public async Task OldChallengeIsSavedAsInvalidatedBeforeItsSuccessorIsAdded()
    {
        var identity = GivenIdentity(false);
        GivenChallenge(identity);
        var challengesAtFirstSave = 0;
        UnitOfWork
            .Setup(x => x.SaveChangesAsync(It.IsAny<CancellationToken>()))
            .Callback(() =>
            {
                if (challengesAtFirstSave == 0)
                {
                    challengesAtFirstSave = Challenges.Count;
                }
            })
            .Returns(Task.CompletedTask);

        await service.RequestAsync(new(Email, ChallengePurpose.VerifyEmail), Audit, default);

        Assert.That(challengesAtFirstSave, Is.EqualTo(1));
        UnitOfWork.Verify(x => x.SaveChangesAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
    }

    [TestCase("unknown"), TestCase("disabled"), TestCase("verified"), TestCase("reset-without-credential")]
    public async Task IneligibleChallengeRequestIsIndistinguishableAndDoesNotQueueDelivery(string scenario)
    {
        if (scenario != "unknown")
        {
            var identity = GivenIdentity();
            if (scenario == "disabled")
            {
                identity.SecurityState = SecurityState.Disabled;
            }

            if (scenario == "reset-without-credential")
            {
                Credentials.Clear();
            }
        }

        // The call completes exactly as an accepted one does: the caller cannot tell the difference.
        await service.RequestAsync(
            new(
                Email,
                scenario == "reset-without-credential" ? ChallengePurpose.ResetPassword : ChallengePurpose.VerifyEmail
            ),
            Audit,
            default
        );
        Assert.That(Deliveries, Is.Empty);
        VerifyCommitted(Times.Once());
    }

    [Test]
    public async Task ResetChallengeUsesShortExpiryAndDoesNotInvalidateConsumedChallenges()
    {
        var identity = GivenIdentity();
        var old = GivenChallenge(identity, ChallengePurpose.ResetPassword);
        old.ConsumedAt = Now.AddSeconds(-1);
        await service.RequestAsync(new(Email, ChallengePurpose.ResetPassword), Audit, default);
        Assert.Multiple(() =>
        {
            Assert.That(old.InvalidatedAt, Is.Null);
            Assert.That(
                Challenges.Single(x => x.ChallengeId != old.ChallengeId).ExpiresAt,
                Is.EqualTo(Now.AddMinutes(15))
            );
        });
    }

    [Test]
    public async Task EmailVerificationConsumesExactlyOnceAndNeverChangesPassword()
    {
        var identity = GivenIdentity(false);
        var challenge = GivenChallenge(identity);
        await service.CompleteAsync(new(Secret, null), Audit, default);
        Assert.Multiple(() =>
        {
            Assert.That(identity.EmailVerifiedAt, Is.EqualTo(Now));
            Assert.That(challenge.ConsumedAt, Is.EqualTo(Now));
            Assert.That(Credentials.Single().PasswordHash, Is.EqualTo(Hash(Password)));
        });
        Refused<UnauthorizedException>(() => service.CompleteAsync(new(Secret, null), Audit, default));
        VerifyEvent("VerifyEmail", "Succeeded");
    }

    [Test]
    public async Task PasswordResetChangesRevisionRevokesAllFamiliesAndInvalidatesOtherChallenges()
    {
        var identity = GivenIdentity();
        var challenge = GivenChallenge(identity, ChallengePurpose.ResetPassword);
        var session = GivenSession(identity.IdentityId);
        var other = GivenSession(identity.IdentityId);
        var verification = new AccountChallenge
        {
            ChallengeId = Guid.NewGuid(),
            IdentityId = identity.IdentityId,
            Purpose = ChallengePurpose.VerifyEmail,
            SecretDigest = "other",
        };
        Challenges.Add(verification);
        await service.CompleteAsync(new(Secret, "replacement password"), Audit, default);
        Assert.Multiple(() =>
        {
            Assert.That(identity.CredentialRevision, Is.EqualTo(2));
            Assert.That(Credentials.Single().PasswordHash, Is.EqualTo(Hash("replacement password")));
            Assert.That(
                Sessions.Select(x => x.SessionId),
                Is.EquivalentTo(new[] { session.SessionId, other.SessionId })
            );
            Assert.That(
                Sessions.All(x => x.RevokedAt == Now && x.RevocationReason == RevocationReason.PasswordReset),
                Is.True
            );
            Assert.That(RefreshTokens.All(x => x.RevokedAt == Now), Is.True);
            Assert.That(verification.InvalidatedAt, Is.EqualTo(Now));
            Assert.That(challenge.ConsumedAt, Is.EqualTo(Now));
        });
        VerifyEvent("ResetPassword", "Succeeded");
    }

    [
        TestCase("unknown"),
        TestCase("disabled"),
        TestCase("expired"),
        TestCase("invalidated"),
        TestCase("consumed"),
        TestCase("revision"),
        TestCase("email")
    ]
    public void UnusableChallengeIsDeniedWithoutMutation(string scenario)
    {
        var identity = GivenIdentity(false);
        var challenge = scenario == "unknown" ? null : GivenChallenge(identity);
        switch (scenario)
        {
            case "disabled":
                identity.SecurityState = SecurityState.Disabled;
                break;
            case "expired":
                challenge!.ExpiresAt = Now;
                break;
            case "invalidated":
                challenge!.InvalidatedAt = Now;
                break;
            case "consumed":
                challenge!.ConsumedAt = Now.AddMinutes(-1);
                break;
            case "revision":
                identity.CredentialRevision++;
                break;
            case "email":
                identity.LoginEmail = "changed@example.test";
                break;
        }
        Refused<UnauthorizedException>(() => service.CompleteAsync(new(Secret, null), Audit, default));
        Assert.Multiple(() =>
        {
            Assert.That(identity.EmailVerifiedAt, Is.Null);
            Assert.That(Events, Is.Empty);
        });
        VerifyCommitted(Times.Never());
    }

    [TestCase(ChallengePurpose.VerifyEmail, true, typeof(BadRequestException))]
    [TestCase(ChallengePurpose.ResetPassword, false, typeof(BadRequestException))]
    [TestCase(ChallengePurpose.ResetPassword, true, typeof(UnauthorizedException))]
    public void CompletionRejectsPurposePayloadMismatchOrAbsentPasswordCredential(
        ChallengePurpose purpose,
        bool hasPassword,
        Type error
    )
    {
        var identity = GivenIdentity(false);
        var challenge = GivenChallenge(identity, purpose);
        if (purpose == ChallengePurpose.ResetPassword && hasPassword)
        {
            Credentials.Clear();
        }

        Refused(error, () => service.CompleteAsync(new(Secret, hasPassword ? Password : null), Audit, default));
        Assert.That(challenge.ConsumedAt, Is.Null);
        VerifyCommitted(Times.Never());
    }

    [Test]
    public void MalformedRequestsAreRejectedBeforeStartingTransactions()
    {
        Refused<BadRequestException>(() =>
            service.RequestAsync(new("bad-email", ChallengePurpose.VerifyEmail), Audit, default)
        );
        Refused<BadRequestException>(() => service.CompleteAsync(new(Secret, "short"), Audit, default));
        Refused<BadRequestException>(() => service.CompleteAsync(new("short", null), Audit, default));
        VerifyNoTransactionStarted();
    }
}
