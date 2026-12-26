namespace Vairas.Authentication.Business.Tests.Services;

[TestFixture, Category("Unit")]
public sealed class ChallengeDeliveryServiceTests
{
    private static readonly DateTimeOffset Start = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);
    private static readonly ChallengeMail Mail = new("student@example.test", ChallengePurpose.VerifyEmail, "token");

    private FakeTimeProvider clock = null!;
    private Mock<IDeliveryQueueRepository> queue = null!;
    private Mock<IUnitOfWork> unitOfWork = null!;
    private Mock<IUnitOfWorkTransaction> transaction = null!;
    private Mock<ISecretProtector> protection = null!;
    private Mock<IChallengeSender> sender = null!;
    private ChallengeDeliveryService service = null!;

    [SetUp]
    public void CreateService()
    {
        clock = new FakeTimeProvider(Start);
        queue = new();
        transaction = new();
        unitOfWork = new();
        unitOfWork.Setup(x => x.BeginTransactionAsync(It.IsAny<CancellationToken>())).ReturnsAsync(transaction.Object);
        protection = new();
        protection
            .Setup(x => x.Unprotect(ProtectionPurposes.Mail, "protected"))
            .Returns(JsonSerializer.Serialize(Mail));
        sender = new();
        sender
            .Setup(x => x.SendAsync(It.IsAny<ChallengeMail>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new DeliveryAttempt(DeliveryOutcome.Sent));
        service = new(queue.Object, unitOfWork.Object, protection.Object, sender.Object, clock);
    }

    [Test]
    public async Task ClaimLeasesTheNextDueLetterOfACurrentChallenge()
    {
        var delivery = GivenDueDelivery(current: true);

        var claimed = await service.ClaimAsync(default);

        Assert.Multiple(() =>
        {
            Assert.That(
                claimed,
                Is.EqualTo(
                    new ClaimedDeliveryDto(
                        delivery.DeliveryId,
                        delivery.ChallengeId,
                        delivery.LeaseId!.Value,
                        "protected",
                        1
                    )
                )
            );
            Assert.That(delivery.Status, Is.EqualTo(DeliveryStatus.Sending));
            Assert.That(delivery.LeasedUntil, Is.EqualTo(Start.AddMinutes(2)));
        });
        VerifyCommitted(Times.Once());
    }

    // Before a letter is taken, the queue is tidied: expired leases are closed and overdue letters expire.
    [Test]
    public async Task ClaimClosesExpiredLeasesAndOverdueLettersFirst()
    {
        var calls = new List<string>();
        queue
            .Setup(x => x.CloseExpiredLeasesAsync(Start, It.IsAny<CancellationToken>()))
            .Callback(() => calls.Add("leases"))
            .Returns(Task.CompletedTask);
        queue
            .Setup(x => x.ExpireOverdueAsync(Start, It.IsAny<CancellationToken>()))
            .Callback(() => calls.Add("overdue"))
            .Returns(Task.CompletedTask);
        queue
            .Setup(x => x.FindNextDueForUpdateAsync(Start, It.IsAny<CancellationToken>()))
            .Callback(() => calls.Add("next"))
            .ReturnsAsync((ChallengeDelivery?)null);

        var claimed = await service.ClaimAsync(default);

        Assert.That(claimed, Is.Null);
        Assert.That(calls, Is.EqualTo(new[] { "leases", "overdue", "next" }));
        VerifyCommitted(Times.Once());
    }

    [Test]
    public async Task ClaimSupersedesTheLetterOfAChallengeThatIsNoLongerCurrent()
    {
        var delivery = GivenDueDelivery(current: false);

        var claimed = await service.ClaimAsync(default);

        Assert.Multiple(() =>
        {
            Assert.That(claimed, Is.Null);
            Assert.That(delivery.Status, Is.EqualTo(DeliveryStatus.Superseded));
            Assert.That(delivery.ProtectedPayload, Is.Null);
        });
        VerifyCommitted(Times.Once());
    }

    [Test]
    public async Task SendHandsTheDecryptedLetterToTheSender()
    {
        var delivery = GivenDueDelivery(current: true);
        var claimed = (await service.ClaimAsync(default))!;

        var attempt = await service.SendAsync(claimed, default);

        Assert.That(attempt, Is.EqualTo(new DeliveryAttempt(DeliveryOutcome.Sent)));
        sender.Verify(x => x.SendAsync(Mail, It.IsAny<CancellationToken>()), Times.Once);
        Assert.That(delivery.ChallengeId, Is.EqualTo(claimed.ChallengeId));
    }

    [Test]
    public async Task SendSkipsALetterWhoseChallengeWasCompletedOrReplacedMeanwhile()
    {
        var claimed = new ClaimedDeliveryDto(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "protected", 1);
        queue
            .Setup(x => x.IsChallengeCurrentAsync(claimed.ChallengeId, Start, It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        var attempt = await service.SendAsync(claimed, default);

        Assert.That(attempt, Is.EqualTo(new DeliveryAttempt(DeliveryOutcome.Superseded)));
        sender.Verify(x => x.SendAsync(It.IsAny<ChallengeMail>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [TestCase("undecryptable")]
    [TestCase("not-json")]
    [TestCase("null")]
    public async Task SendFailsALetterWhosePayloadCannotBeRead(string scenario)
    {
        var claimed = new ClaimedDeliveryDto(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), scenario, 1);
        queue
            .Setup(x => x.IsChallengeCurrentAsync(claimed.ChallengeId, Start, It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);
        protection
            .Setup(x => x.Unprotect(ProtectionPurposes.Mail, "undecryptable"))
            .Throws(new ServiceUnavailableException());
        protection.Setup(x => x.Unprotect(ProtectionPurposes.Mail, "not-json")).Returns("{");
        protection.Setup(x => x.Unprotect(ProtectionPurposes.Mail, "null")).Returns("null");

        var attempt = await service.SendAsync(claimed, default);

        Assert.That(attempt, Is.EqualTo(new DeliveryAttempt(DeliveryOutcome.Failed, "PAYLOAD_UNAVAILABLE")));
        sender.Verify(x => x.SendAsync(It.IsAny<ChallengeMail>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [TestCase(DeliveryOutcome.Sent, DeliveryStatus.Sent)]
    [TestCase(DeliveryOutcome.Failed, DeliveryStatus.Failed)]
    [TestCase(DeliveryOutcome.Unknown, DeliveryStatus.Unknown)]
    [TestCase(DeliveryOutcome.Superseded, DeliveryStatus.Superseded)]
    public async Task CompleteRecordsTheFinalOutcomeAndErasesThePayload(DeliveryOutcome outcome, DeliveryStatus status)
    {
        var delivery = GivenLeasedDelivery(attempts: 1);

        await service.CompleteAsync(delivery.DeliveryId, delivery.LeaseId!.Value, new(outcome, "CODE"), default);

        Assert.Multiple(() =>
        {
            Assert.That(delivery.Status, Is.EqualTo(status));
            Assert.That(delivery.ProtectedPayload, Is.Null);
            Assert.That(delivery.LastErrorCode, Is.EqualTo("CODE"));
            Assert.That(delivery.LeaseId, Is.Null);
        });
        VerifyCommitted(Times.Once());
    }

    [TestCase(1, 2)]
    [TestCase(5, 32)]
    [TestCase(7, 128)]
    public async Task CompleteReturnsALetterThatMayBeRetriedWithAGrowingDelay(int attempts, int delaySeconds)
    {
        var delivery = GivenLeasedDelivery(attempts);

        await service.CompleteAsync(
            delivery.DeliveryId,
            delivery.LeaseId!.Value,
            new(DeliveryOutcome.Retry, "SMTP_UNAVAILABLE"),
            default
        );

        Assert.Multiple(() =>
        {
            Assert.That(delivery.Status, Is.EqualTo(DeliveryStatus.Pending));
            Assert.That(delivery.NextAttemptAt, Is.EqualTo(Start.AddSeconds(delaySeconds)));
            Assert.That(delivery.ProtectedPayload, Is.EqualTo("protected"));
            Assert.That(delivery.LastErrorCode, Is.EqualTo("SMTP_UNAVAILABLE"));
        });
        VerifyCommitted(Times.Once());
    }

    [TestCase("attempts")]
    [TestCase("expired")]
    public async Task CompleteGivesUpWhenTheAttemptsOrTheChallengeLifetimeRanOut(string scenario)
    {
        var delivery = GivenLeasedDelivery(attempts: scenario == "attempts" ? 8 : 1);
        if (scenario == "expired")
        {
            delivery.ExpiresAt = Start;
        }

        await service.CompleteAsync(
            delivery.DeliveryId,
            delivery.LeaseId!.Value,
            new(DeliveryOutcome.Retry, "SMTP_UNAVAILABLE"),
            default
        );

        Assert.Multiple(() =>
        {
            Assert.That(delivery.Status, Is.EqualTo(DeliveryStatus.Failed));
            Assert.That(delivery.ProtectedPayload, Is.Null);
        });
    }

    [TestCase("unknown")]
    [TestCase("another-lease")]
    public async Task CompleteIgnoresTheReportOfAWorkerThatLostItsLease(string scenario)
    {
        var delivery = GivenLeasedDelivery(attempts: 1);
        var deliveryId = scenario == "unknown" ? Guid.NewGuid() : delivery.DeliveryId;

        await service.CompleteAsync(deliveryId, Guid.NewGuid(), new(DeliveryOutcome.Sent), default);

        Assert.Multiple(() =>
        {
            Assert.That(delivery.Status, Is.EqualTo(DeliveryStatus.Sending));
            Assert.That(delivery.ProtectedPayload, Is.EqualTo("protected"));
        });
        unitOfWork.Verify(x => x.SaveChangesAsync(It.IsAny<CancellationToken>()), Times.Never);
        VerifyCommitted(Times.Never());
    }

    private ChallengeDelivery GivenDueDelivery(bool current)
    {
        var delivery = new ChallengeDelivery
        {
            DeliveryId = Guid.NewGuid(),
            ChallengeId = Guid.NewGuid(),
            ProtectedPayload = "protected",
            CreatedAt = Start,
            NextAttemptAt = Start,
            ExpiresAt = Start.AddHours(24),
        };
        queue.Setup(x => x.FindNextDueForUpdateAsync(Start, It.IsAny<CancellationToken>())).ReturnsAsync(delivery);
        queue
            .Setup(x => x.IsChallengeCurrentAsync(delivery.ChallengeId, Start, It.IsAny<CancellationToken>()))
            .ReturnsAsync(current);
        return delivery;
    }

    private ChallengeDelivery GivenLeasedDelivery(int attempts)
    {
        var delivery = new ChallengeDelivery
        {
            DeliveryId = Guid.NewGuid(),
            ChallengeId = Guid.NewGuid(),
            ProtectedPayload = "protected",
            Attempts = attempts - 1,
            CreatedAt = Start,
            NextAttemptAt = Start,
            ExpiresAt = Start.AddHours(24),
        };
        delivery.Lease(Start, DeliveryLimits.Lease);
        queue
            .Setup(x => x.FindForUpdateAsync(delivery.DeliveryId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(delivery);
        return delivery;
    }

    private void VerifyCommitted(Times times)
    {
        transaction.Verify(x => x.CommitAsync(It.IsAny<CancellationToken>()), times);
    }
}
