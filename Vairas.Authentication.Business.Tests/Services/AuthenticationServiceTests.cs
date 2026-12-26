namespace Vairas.Authentication.Business.Tests.Services;

[TestFixture, Category("Unit")]
public sealed class AuthenticationServiceTests : ServiceTestBase
{
    private AuthenticationService service = null!;

    [SetUp]
    public void CreateService()
    {
        service = new(
            UnitOfWork.Object,
            IdentityRepository.Object,
            SessionRepository.Object,
            OperationRepository.Object,
            EventRepository.Object,
            ChallengeIssuance,
            SessionLifecycle,
            Passwords.Object,
            Throttle.Object,
            Clock
        );
    }

    [Test]
    public async Task RegistrationCreatesCredentialVerificationAndProtectedDeliveryWithoutSession()
    {
        await service.RegisterAsync(new(" STUDENT@EXAMPLE.TEST ", Password), Audit, default);
        var identity = Identities.Single();
        var challenge = Challenges.Single();
        var delivery = Deliveries.Single();
        var mail = JsonSerializer.Deserialize<ChallengeMail>(
            Protection.Object.Unprotect(ProtectionPurposes.Mail, delivery.ProtectedPayload!)
        )!;
        Assert.Multiple(() =>
        {
            Assert.That(identity.LoginEmail, Is.EqualTo(Email));
            Assert.That(identity.EmailVerifiedAt, Is.Null);
            Assert.That(Credentials.Single().PasswordHash, Is.EqualTo(Hash(Password)));
            Assert.That(challenge.IdentityId, Is.EqualTo(identity.IdentityId));
            Assert.That(challenge.ExpiresAt, Is.EqualTo(Now.AddHours(24)));
            Assert.That(challenge.SecretDigest, Is.EqualTo(OpaqueSecret.Digest(mail.Token)));
            Assert.That(challenge.SecretDigest, Is.Not.EqualTo(mail.Token));
            Assert.That(mail, Is.EqualTo(new ChallengeMail(Email, ChallengePurpose.VerifyEmail, mail.Token)));
            Assert.That(delivery.ChallengeId, Is.EqualTo(challenge.ChallengeId));
            Assert.That(Sessions, Is.Empty);
            Assert.That(ThrottleChecks.Single(), Is.EqualTo((Email, "registration")));
        });
        VerifyEvent("Registered", "Accepted");
        VerifyCommitted(Times.Once());
    }

    // The letter is read by the mail worker of any running version: the stored JSON keeps its property names and
    // the text form of the purpose.
    [Test]
    public async Task QueuedLetterKeepsItsStoredJsonShape()
    {
        await service.RegisterAsync(new(Email, Password), Audit, default);

        var json = Protection.Object.Unprotect(ProtectionPurposes.Mail, Deliveries.Single().ProtectedPayload!);
        using var document = JsonDocument.Parse(json);
        Assert.Multiple(() =>
        {
            Assert.That(
                document.RootElement.EnumerateObject().Select(x => x.Name),
                Is.EqualTo(new[] { "Recipient", "Purpose", "Token" })
            );
            Assert.That(document.RootElement.GetProperty("Purpose").GetString(), Is.EqualTo("VerifyEmail"));
        });
    }

    [Test]
    public async Task DuplicateAnonymousRegistrationDoesNotReplaceAccountOrPassword()
    {
        var existing = GivenIdentity();
        await service.RegisterAsync(new(Email, "another long password"), Audit, default);
        Assert.Multiple(() =>
        {
            Assert.That(Identities.Single().IdentityId, Is.EqualTo(existing.IdentityId));
            Assert.That(Credentials.Single().PasswordHash, Is.EqualTo(Hash(Password)));
            Assert.That(Challenges, Is.Empty);
            Assert.That(Events, Is.Empty);
        });
    }

    [Test]
    public async Task LoginCreatesSessionAndHashedRefreshCredentialWithBoundAccessToken()
    {
        var identity = GivenIdentity();
        var pair = await service.LoginAsync(new(Email, Password), Audit, default);
        var session = Sessions.Single();
        var refresh = RefreshTokens.Single();
        Assert.Multiple(() =>
        {
            Assert.That(pair.IdentityId, Is.EqualTo(identity.IdentityId));
            Assert.That(pair.SessionId, Is.EqualTo(session.SessionId));
            Assert.That(pair.TokenType, Is.EqualTo("Bearer"));
            Assert.That(pair.ExpiresIn, Is.EqualTo(300));
            Assert.That(pair.AccessToken, Is.EqualTo("fake-access-token"));
            Assert.That(refresh.SecretDigest, Is.EqualTo(OpaqueSecret.Digest(pair.RefreshToken)));
            Assert.That(refresh.ExpiresAt, Is.EqualTo(Now.AddDays(7)));
            Assert.That(session.ExpiresAt, Is.EqualTo(Now.AddDays(30)));
            Assert.That(
                IssuedTokens.Single(),
                Is.EqualTo((identity.IdentityId, session.SessionId, Now, Now.AddSeconds(300)))
            );
        });
        VerifyEvent("SessionCreated", "Succeeded");
    }

    [
        TestCase("unknown"),
        TestCase("no-credential"),
        TestCase("wrong-password"),
        TestCase("unverified"),
        TestCase("disabled"),
        TestCase("revision-changed"),
        TestCase("removed")
    ]
    public void LoginDeniesIneligibleCredentialsWithoutCreatingSessionAndCommitsAudit(string scenario)
    {
        var identity = scenario == "unknown" ? null : GivenIdentity(scenario != "unverified");
        if (scenario == "no-credential")
        {
            Credentials.Clear();
        }

        if (scenario == "disabled")
        {
            identity!.SecurityState = SecurityState.Disabled;
        }

        if (scenario == "revision-changed")
        {
            DuringPasswordVerification = () => identity!.AdvanceCredentialRevision();
        }

        if (scenario == "removed")
        {
            DuringPasswordVerification = () => Identities.Clear();
        }

        Refused<UnauthorizedException>(() =>
            service.LoginAsync(new(Email, scenario == "wrong-password" ? "wrong" : Password), Audit, default)
        );
        Assert.That(Sessions, Is.Empty);
        // The transaction that only reads the account is not committed; the one that records the denial is.
        VerifyCommitted(Times.Once());
        Passwords.Verify(
            x => x.DummyVerify(It.IsAny<string>()),
            scenario is "unknown" or "no-credential" ? Times.Once() : Times.Never()
        );
        VerifyEvent("Login", "Denied");
    }

    // The rollback itself belongs to the database; here the service must let the failure through without saving
    // or committing what it prepared.
    [Test]
    public void TokenIssuanceFailureRollsBackSessionAndRefreshWrites()
    {
        GivenIdentity();
        Tokens
            .Setup(x =>
                x.Issue(It.IsAny<Guid>(), It.IsAny<Guid>(), It.IsAny<DateTimeOffset>(), It.IsAny<DateTimeOffset>())
            )
            .Throws(new ServiceUnavailableException());
        Refused<ServiceUnavailableException>(() => service.LoginAsync(new(Email, Password), Audit, default));
        UnitOfWork.Verify(x => x.SaveChangesAsync(It.IsAny<CancellationToken>()), Times.Never);
        VerifyCommitted(Times.Never());
    }

    [Test]
    public void ThrottleRejectsBeforeStoreMutation()
    {
        Throttle.Setup(x => x.Check(It.IsAny<string>(), It.IsAny<string>())).Throws(new TooManyRequestsException());
        Refused<TooManyRequestsException>(() => service.RegisterAsync(new(Email, Password), Audit, default));
        VerifyNoTransactionStarted();
    }

    [Test]
    public async Task RefreshDelegatesDigestsAndCorrelationToAtomicRotationAndCapsAccessToSessionExpiry()
    {
        var identity = GivenIdentity();
        var session = GivenSession(identity.IdentityId, 20);
        Rotation = new("Rotated", identity.IdentityId, session.SessionId);
        var pair = await service.RefreshAsync(new(Secret), Audit, default);
        var call = Rotations.Single();
        Assert.Multiple(() =>
        {
            Assert.That(call.PresentedDigest, Is.EqualTo(OpaqueSecret.Digest(Secret)));
            Assert.That(call.SuccessorId, Is.Not.EqualTo(Guid.Empty));
            Assert.That(call.SuccessorDigest, Is.EqualTo(OpaqueSecret.Digest(pair.RefreshToken)));
            Assert.That(call.SuccessorDigest, Is.Not.EqualTo(call.PresentedDigest));
            Assert.That(call.CorrelationId, Is.EqualTo(Audit.CorrelationId));
            Assert.That(call.At, Is.EqualTo(Now));
            Assert.That(pair.ExpiresIn, Is.EqualTo(20));
            Assert.That(pair.SessionId, Is.EqualTo(session.SessionId));
        });
    }

    [
        TestCase("Replayed"),
        TestCase("Expired"),
        TestCase("Revoked"),
        TestCase("Unknown"),
        TestCase("missing-identity"),
        TestCase("missing-session")
    ]
    public void RefreshRotationDenialsAreCommittedBeforeErrorAndNeverIssueAccess(string outcome)
    {
        Rotation = outcome switch
        {
            "missing-identity" => new("Rotated", null, Guid.NewGuid()),
            "missing-session" => new("Rotated", Guid.NewGuid(), Guid.NewGuid()),
            _ => new(outcome, null, null),
        };
        Refused<UnauthorizedException>(() => service.RefreshAsync(new(Secret), Audit, default));
        VerifyCommitted(Times.Once());
        Assert.That(IssuedTokens, Is.Empty);
    }

    [Test]
    public void ExpiredRotatedSessionDoesNotIssueAccess()
    {
        var identity = GivenIdentity();
        var session = GivenSession(identity.IdentityId, 0);
        Rotation = new("Rotated", identity.IdentityId, session.SessionId);
        Refused<UnauthorizedException>(() => service.RefreshAsync(new(Secret), Audit, default));
        Assert.That(IssuedTokens, Is.Empty);
    }

    [TestCase(10, true), TestCase(100, true), TestCase(0, false)]
    public async Task ValidationReturnsExactPairAndAdmissionCappedBySessionExpiry(int seconds, bool active)
    {
        var identity = GivenIdentity();
        var session = GivenSession(identity.IdentityId, seconds);
        var result = await service.ValidateSessionAsync(new(identity.IdentityId, session.SessionId), default);
        Assert.Multiple(() =>
        {
            Assert.That(result.Active, Is.EqualTo(active));
            Assert.That(result.IdentityId, Is.EqualTo(identity.IdentityId));
            Assert.That(result.SessionId, Is.EqualTo(session.SessionId));
            Assert.That(result.ValidUntil, Is.EqualTo(Now.AddSeconds(active ? Math.Min(seconds, 30) : 30)));
        });
    }

    [Test]
    public async Task ValidationDeniesAnotherIdentitysSession()
    {
        var identity = GivenIdentity();
        var other = GivenSession(Guid.NewGuid());
        var result = await service.ValidateSessionAsync(new(identity.IdentityId, other.SessionId), default);
        Assert.That(result.Active, Is.False);
    }

    [Test]
    public async Task SelfLogoutRevokesFamilyAndCanReplayExactOperationWithoutRepeatingAudit()
    {
        var identity = GivenIdentity();
        var session = GivenSession(identity.IdentityId);
        var actor = new UserActor(identity.IdentityId, session.SessionId);
        var command = new RevokeSessionCommand(session.SessionId, Guid.NewGuid());
        var first = await service.RevokeSessionAsync(command, actor, Audit, default);
        var second = await service.RevokeSessionAsync(command, actor, Audit, default);
        Assert.Multiple(() =>
        {
            Assert.That(second, Is.EqualTo(first));
            Assert.That(Sessions.Single().RevocationReason, Is.EqualTo(RevocationReason.UserRevoked));
            Assert.That(RefreshTokens.Single().RevokedAt, Is.EqualTo(Now));
            Assert.That(Operations, Has.Count.EqualTo(1));
            Assert.That(Events, Has.Count.EqualTo(1));
        });
        VerifyEvent("SessionRevoked", "Succeeded");
    }

    [Test]
    public async Task RevocationNeverPrecedesTheSessionOrTokenWrittenByAFasterClock()
    {
        // Another instance (or the database rotation) stamped these facts 90 s ahead of this instance's clock.
        var identity = GivenIdentity();
        var session = GivenSession(identity.IdentityId);
        var ahead = Now.AddSeconds(90);
        session.CreatedAt = ahead;
        var token = RefreshTokens.Single();
        token.CreatedAt = ahead;
        await service.RevokeSessionAsync(
            new(session.SessionId, Guid.NewGuid()),
            new UserActor(identity.IdentityId, session.SessionId),
            Audit,
            default
        );
        Assert.Multiple(() =>
        {
            Assert.That(session.RevokedAt, Is.EqualTo(ahead));
            Assert.That(token.RevokedAt, Is.EqualTo(ahead));
        });
    }

    [Test]
    public async Task RevocationOperationCannotBeReboundToAnotherTarget()
    {
        var identity = GivenIdentity();
        var caller = GivenSession(identity.IdentityId);
        var target = GivenSession(identity.IdentityId);
        var actor = new UserActor(identity.IdentityId, caller.SessionId);
        var operation = Guid.NewGuid();
        await service.RevokeSessionAsync(new(target.SessionId, operation), actor, Audit, default);
        Refused<ConflictException>(() =>
            service.RevokeSessionAsync(new(caller.SessionId, operation), actor, Audit, default)
        );
        Assert.That(caller.RevokedAt, Is.Null);
    }

    [TestCase(false), TestCase(true)]
    public void UnknownOrForeignTargetPersistsAndReplaysSameNotFoundOutcome(bool foreign)
    {
        var identity = GivenIdentity();
        var caller = GivenSession(identity.IdentityId);
        var target = foreign ? GivenSession(Guid.NewGuid()).SessionId : Guid.NewGuid();
        var command = new RevokeSessionCommand(target, Guid.NewGuid());
        var actor = new UserActor(identity.IdentityId, caller.SessionId);
        Refused<NotFoundException>(() => service.RevokeSessionAsync(command, actor, Audit, default));
        Refused<NotFoundException>(() => service.RevokeSessionAsync(command, actor, Audit, default));
        Assert.Multiple(() =>
        {
            Assert.That(Operations.Single().OutcomeStatus, Is.EqualTo(404));
            Assert.That(Events, Has.Count.EqualTo(1));
        });
        VerifyEvent("SessionRevocationRejected", "NotFound");
        // The refusal is remembered: it was committed before the caller learned about it.
        VerifyCommitted(Times.Once());
    }

    [Test]
    public void RevokedCallerCannotCreateNewRevocationOperation()
    {
        var identity = GivenIdentity();
        var caller = GivenSession(identity.IdentityId);
        caller.RevokedAt = Now;
        caller.RevocationReason = RevocationReason.PasswordReset;
        Refused<UnauthorizedException>(() =>
            service.RevokeSessionAsync(
                new(caller.SessionId, Guid.NewGuid()),
                new(identity.IdentityId, caller.SessionId),
                Audit,
                default
            )
        );
        Assert.That(Operations, Is.Empty);
    }

    [Test]
    public void MalformedRequestsAreRejectedBeforeStartingTransactions()
    {
        Refused<BadRequestException>(() => service.RegisterAsync(new("bad-email", Password), Audit, default));
        Refused<BadRequestException>(() => service.LoginAsync(new(Email, ""), Audit, default));
        Refused<BadRequestException>(() => service.RefreshAsync(new("short"), Audit, default));
        Refused<BadRequestException>(() => service.ValidateSessionAsync(new(Guid.Empty, Guid.NewGuid()), default));
        Refused<BadRequestException>(() =>
            service.RevokeSessionAsync(
                new(Guid.Empty, Guid.NewGuid()),
                new(Guid.NewGuid(), Guid.NewGuid()),
                Audit,
                default
            )
        );
        VerifyNoTransactionStarted();
    }
}
