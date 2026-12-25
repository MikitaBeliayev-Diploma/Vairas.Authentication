namespace Vairas.Authentication.Business.Tests.Services;

/// <summary>
/// Builds the business services over mocked repositories, unit of work and adapters. The repositories answer from
/// the lists below, which also receive whatever a service adds. Nothing here opens a connection, so a rollback
/// cannot be observed: a test checks instead that the transaction was not committed.
/// </summary>
public abstract class ServiceTestBase
{
    protected const string Email = "student@example.test";
    protected const string Password = "a sufficiently long password";
    protected const string Secret = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
    protected const string Browser = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg";
    protected const string Issuer = "https://issuer.test";
    protected const string RedirectUri = "https://client.test/callback";
    protected const string AccessToken = "fake-access-token";
    protected const int AccessTokenSeconds = 300;
    protected static readonly DateTimeOffset Start = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);
    protected static readonly AuditContext Audit = new(Guid.Parse("11111111-1111-1111-1111-111111111111"));

    protected FakeTimeProvider Clock = null!;

    // The rows the repositories find, and what the services added to them.
    protected List<Identity> Identities = null!;
    protected List<PasswordCredential> Credentials = null!;
    protected List<ExternalIdentity> ExternalIdentities = null!;
    protected List<AuthSession> Sessions = null!;
    protected List<RefreshToken> RefreshTokens = null!;
    protected List<AccountChallenge> Challenges = null!;
    protected List<ChallengeDelivery> Deliveries = null!;
    protected List<OidcRequest> OidcRequests = null!;
    protected List<AuthOperation> Operations = null!;
    protected List<SecurityEvent> Events = null!;

    // What the services asked of the unit of work and the adapters, in call order.
    protected List<string> Locks = null!;
    protected List<Guid> IdentityLocks = null!;
    protected List<(string Email, string Operation)> ThrottleChecks = null!;
    protected List<(Guid Identity, Guid Session, DateTimeOffset Now, DateTimeOffset Expires)> IssuedTokens = null!;
    protected List<(
        string PresentedDigest,
        Guid SuccessorId,
        string SuccessorDigest,
        Guid CorrelationId,
        DateTimeOffset At
    )> Rotations = null!;

    protected Mock<IUnitOfWork> UnitOfWork = null!;
    protected Mock<IUnitOfWorkTransaction> Transaction = null!;
    protected Mock<IIdentityRepository> IdentityRepository = null!;
    protected Mock<ISessionRepository> SessionRepository = null!;
    protected Mock<IAccountChallengeRepository> ChallengeRepository = null!;
    protected Mock<IOidcRequestRepository> OidcRequestRepository = null!;
    protected Mock<IAuthOperationRepository> OperationRepository = null!;
    protected Mock<ISecurityEventRepository> EventRepository = null!;
    protected Mock<IPasswordHasher> Passwords = null!;
    protected Mock<IUserTokenIssuer> Tokens = null!;
    protected Mock<ISecretProtector> Protection = null!;
    protected Mock<IAccountThrottle> Throttle = null!;

    /// <summary>What the database function that rotates refresh tokens answers.</summary>
    protected RefreshRotation Rotation = null!;

    /// <summary>Something else changes the state while the password is being verified outside any transaction.</summary>
    protected Action? DuringPasswordVerification;

    protected SessionLifecycleService SessionLifecycle = null!;
    protected ChallengeIssuanceService ChallengeIssuance = null!;

    protected DateTimeOffset Now => Clock.GetUtcNow();

    [SetUp]
    public void CreateCollaborators()
    {
        Clock = new FakeTimeProvider(Start);
        (Identities, Credentials, ExternalIdentities) = ([], [], []);
        (Sessions, RefreshTokens, Challenges, Deliveries) = ([], [], [], []);
        (OidcRequests, Operations, Events) = ([], [], []);
        (Locks, IdentityLocks, ThrottleChecks, IssuedTokens, Rotations) = ([], [], [], [], []);
        Rotation = new("Denied", null, null);
        DuringPasswordVerification = null;

        SetUpUnitOfWork();
        SetUpIdentityRepository();
        SetUpSessionRepository();
        SetUpChallengeRepository();
        SetUpJournals();
        SetUpAdapters();

        SessionLifecycle = new(SessionRepository.Object, EventRepository.Object, Tokens.Object);
        ChallengeIssuance = new(ChallengeRepository.Object, UnitOfWork.Object, Protection.Object);
    }

    /// <summary>An identity with a password credential, verified unless told otherwise.</summary>
    protected Identity GivenIdentity(bool verified = true)
    {
        var identity = new Identity
        {
            IdentityId = Guid.NewGuid(),
            LoginEmail = Email,
            EmailVerifiedAt = verified ? Now : null,
            CreatedAt = Now,
        };
        Identities.Add(identity);
        Credentials.Add(
            new PasswordCredential
            {
                IdentityId = identity.IdentityId,
                PasswordHash = Hash(Password),
                ChangedAt = Now,
            }
        );
        return identity;
    }

    /// <summary>A session with one refresh token whose secret is <see cref="Secret"/>.</summary>
    protected AuthSession GivenSession(Guid identityId, int seconds = 3600)
    {
        var session = new AuthSession
        {
            SessionId = Guid.NewGuid(),
            IdentityId = identityId,
            CreatedAt = Now,
            ExpiresAt = Now.AddSeconds(seconds),
        };
        Sessions.Add(session);
        RefreshTokens.Add(
            new RefreshToken
            {
                RefreshTokenId = Guid.NewGuid(),
                SessionId = session.SessionId,
                SecretDigest = OpaqueSecret.Digest(Secret),
                ExpiresAt = session.ExpiresAt,
            }
        );
        return session;
    }

    /// <summary>An open challenge whose secret is <see cref="Secret"/>.</summary>
    protected AccountChallenge GivenChallenge(
        Identity identity,
        ChallengePurpose purpose = ChallengePurpose.VerifyEmail
    )
    {
        var challenge = new AccountChallenge
        {
            ChallengeId = Guid.NewGuid(),
            IdentityId = identity.IdentityId,
            Purpose = purpose,
            LoginEmail = Email,
            CredentialRevision = identity.CredentialRevision,
            SecretDigest = OpaqueSecret.Digest(Secret),
            CreatedAt = Now,
            ExpiresAt = Now.AddMinutes(15),
        };
        Challenges.Add(challenge);
        return challenge;
    }

    protected ExternalIdentity GivenExternalIdentity(Guid identityId, ExternalSubject subject)
    {
        var external = new ExternalIdentity
        {
            ExternalIdentityId = Guid.NewGuid(),
            IdentityId = identityId,
            Issuer = subject.Issuer,
            Subject = subject.Subject,
        };
        ExternalIdentities.Add(external);
        return external;
    }

    protected static string Hash(string password)
    {
        return "hash:" + password;
    }

    /// <summary>The service refuses with exactly this kind of error.</summary>
    protected static void Refused<TException>(Func<Task> action)
        where TException : VairasBaseException
    {
        Assert.ThrowsAsync<TException>(async () => await action());
    }

    protected static void Refused(Type exception, Func<Task> action)
    {
        Assert.ThrowsAsync(exception, async () => await action());
    }

    /// <summary>Exactly one audit event of this type was written, for this request, at the current time.</summary>
    protected void VerifyEvent(string type, string outcome)
    {
        var entry = Events.Single(x => x.EventType == type);
        Assert.Multiple(() =>
        {
            Assert.That(entry.OutcomeCode, Is.EqualTo(outcome));
            Assert.That(entry.CorrelationId, Is.EqualTo(Audit.CorrelationId));
            Assert.That(entry.OccurredAt, Is.EqualTo(Now));
        });
    }

    protected void VerifyCommitted(Times times)
    {
        Transaction.Verify(x => x.CommitAsync(It.IsAny<CancellationToken>()), times);
    }

    protected void VerifyNoTransactionStarted()
    {
        UnitOfWork.Verify(x => x.BeginTransactionAsync(It.IsAny<CancellationToken>()), Times.Never);
    }

    private void SetUpUnitOfWork()
    {
        Transaction = new();
        UnitOfWork = new();
        UnitOfWork.Setup(x => x.BeginTransactionAsync(It.IsAny<CancellationToken>())).ReturnsAsync(Transaction.Object);
        UnitOfWork
            .Setup(x => x.LockAsync(Capture.In(Locks), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
        UnitOfWork
            .Setup(x => x.LockIdentityAsync(Capture.In(IdentityLocks), It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
    }

    private void SetUpIdentityRepository()
    {
        IdentityRepository = new();
        IdentityRepository
            .Setup(x => x.FindByIdAsync(It.IsAny<Guid>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Guid id, CancellationToken _) => Identities.SingleOrDefault(x => x.IdentityId == id));
        IdentityRepository
            .Setup(x => x.FindByLoginEmailAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                (string email, CancellationToken _) => Identities.SingleOrDefault(x => x.LoginEmail == email)
            );
        IdentityRepository
            .Setup(x => x.FindCredentialAsync(It.IsAny<Guid>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Guid id, CancellationToken _) => Credentials.SingleOrDefault(x => x.IdentityId == id));
        IdentityRepository
            .Setup(x => x.FindExternalAsync(It.IsAny<string>(), It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                (string issuer, string subject, CancellationToken _) =>
                    ExternalIdentities.SingleOrDefault(x => x.Issuer == issuer && x.Subject == subject)
            );
        IdentityRepository.Setup(x => x.Add(Capture.In(Identities)));
        IdentityRepository.Setup(x => x.Add(Capture.In(Credentials)));
        IdentityRepository.Setup(x => x.Add(Capture.In(ExternalIdentities)));
    }

    private void SetUpSessionRepository()
    {
        SessionRepository = new();
        SessionRepository
            .Setup(x => x.FindByIdAsync(It.IsAny<Guid>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Guid id, CancellationToken _) => Sessions.SingleOrDefault(x => x.SessionId == id));
        SessionRepository
            .Setup(x => x.FindByIdentityIdAsync(It.IsAny<Guid>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Guid id, CancellationToken _) => Sessions.Where(x => x.IdentityId == id).ToList());
        SessionRepository
            .Setup(x => x.FindRefreshTokensAsync(It.IsAny<Guid>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Guid id, CancellationToken _) => RefreshTokens.Where(x => x.SessionId == id).ToList());
        SessionRepository.Setup(x => x.Add(Capture.In(Sessions)));
        SessionRepository.Setup(x => x.Add(Capture.In(RefreshTokens)));
        SessionRepository
            .Setup(x =>
                x.RotateRefreshTokenAsync(
                    It.IsAny<string>(),
                    It.IsAny<Guid>(),
                    It.IsAny<string>(),
                    It.IsAny<Guid>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(
                (
                    string presentedDigest,
                    Guid successorId,
                    string successorDigest,
                    Guid correlationId,
                    DateTimeOffset at,
                    CancellationToken _
                ) =>
                {
                    Rotations.Add((presentedDigest, successorId, successorDigest, correlationId, at));
                    return Rotation;
                }
            );
    }

    private void SetUpChallengeRepository()
    {
        ChallengeRepository = new();
        ChallengeRepository
            .Setup(x => x.FindBySecretDigestAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                (string digest, CancellationToken _) => Challenges.SingleOrDefault(x => x.SecretDigest == digest)
            );
        // Every challenge of the purpose is returned, also the closed ones: the services must tell them apart.
        ChallengeRepository
            .Setup(x => x.FindOpenAsync(It.IsAny<Guid>(), It.IsAny<ChallengePurpose>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                (Guid id, ChallengePurpose purpose, CancellationToken _) =>
                    Challenges.Where(x => x.IdentityId == id && x.Purpose == purpose).ToList()
            );
        ChallengeRepository
            .Setup(x => x.FindDeliveriesAsync(It.IsAny<Guid>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Guid id, CancellationToken _) => Deliveries.Where(x => x.ChallengeId == id).ToList());
        ChallengeRepository.Setup(x => x.Add(Capture.In(Challenges)));
        ChallengeRepository.Setup(x => x.Add(Capture.In(Deliveries)));
    }

    private void SetUpJournals()
    {
        OidcRequestRepository = new();
        OidcRequestRepository
            .Setup(x => x.FindByStateDigestAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                (string digest, CancellationToken _) => OidcRequests.SingleOrDefault(x => x.StateDigest == digest)
            );
        OidcRequestRepository.Setup(x => x.Add(Capture.In(OidcRequests)));

        OperationRepository = new();
        OperationRepository
            .Setup(x => x.FindByIdAsync(It.IsAny<Guid>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((Guid id, CancellationToken _) => Operations.SingleOrDefault(x => x.OperationId == id));
        OperationRepository.Setup(x => x.Add(Capture.In(Operations)));

        EventRepository = new();
        EventRepository.Setup(x => x.Add(Capture.In(Events)));
    }

    private void SetUpAdapters()
    {
        Passwords = new();
        Passwords.Setup(x => x.Hash(It.IsAny<string>())).Returns((string password) => Hash(password));
        Passwords
            .Setup(x => x.Verify(It.IsAny<string>(), It.IsAny<string>()))
            .Returns(
                (string hash, string password) =>
                {
                    DuringPasswordVerification?.Invoke();
                    return hash == Hash(password);
                }
            );

        Tokens = new();
        Tokens.SetupGet(x => x.LifetimeSeconds).Returns(AccessTokenSeconds);
        Tokens
            .Setup(x =>
                x.Issue(It.IsAny<Guid>(), It.IsAny<Guid>(), It.IsAny<DateTimeOffset>(), It.IsAny<DateTimeOffset>())
            )
            .Returns(
                (Guid identityId, Guid sessionId, DateTimeOffset now, DateTimeOffset expiresAt) =>
                {
                    IssuedTokens.Add((identityId, sessionId, now, expiresAt));
                    return AccessToken;
                }
            );

        // A value protected for one purpose cannot be read back under another.
        Protection = new();
        Protection
            .Setup(x => x.Protect(It.IsAny<string>(), It.IsAny<string>()))
            .Returns((string purpose, string value) => purpose + ":" + value);
        Protection
            .Setup(x => x.Unprotect(It.IsAny<string>(), It.IsAny<string>()))
            .Returns(
                (string purpose, string value) =>
                    value.StartsWith(purpose + ":", StringComparison.Ordinal)
                        ? value[(purpose.Length + 1)..]
                        : throw new ServiceUnavailableException()
            );

        Throttle = new();
        Throttle
            .Setup(x => x.Check(It.IsAny<string>(), It.IsAny<string>()))
            .Callback((string email, string operation) => ThrottleChecks.Add((email, operation)));
    }
}
