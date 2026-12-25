namespace Vairas.Authentication.Domain.Tests.Entities;

[TestFixture, Category("Unit")]
public sealed class ChallengeDeliveryTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);

    [Test]
    public void LeasingHandsTheLetterToOneWorkerAndCountsTheAttempt()
    {
        var delivery = Delivery();

        delivery.Lease(Now, TimeSpan.FromMinutes(2));

        Assert.Multiple(() =>
        {
            Assert.That(delivery.Status, Is.EqualTo(DeliveryStatus.Sending));
            Assert.That(delivery.Attempts, Is.EqualTo(1));
            Assert.That(delivery.LeaseId, Is.Not.Null.And.Not.EqualTo(Guid.Empty));
            Assert.That(delivery.LeasedUntil, Is.EqualTo(Now.AddMinutes(2)));
            Assert.That(delivery.IsLeasedBy(delivery.LeaseId!.Value), Is.True);
            Assert.That(delivery.IsLeasedBy(Guid.NewGuid()), Is.False);
        });
    }

    [Test]
    public void ALetterThatIsNotBeingSentIsLeasedByNobody()
    {
        var delivery = Delivery();
        delivery.Lease(Now, TimeSpan.FromMinutes(2));
        var lease = delivery.LeaseId!.Value;

        delivery.Finish(DeliveryStatus.Sent, null);

        Assert.That(delivery.IsLeasedBy(lease), Is.False);
    }

    [Test]
    public void SupersedingErasesThePayload()
    {
        var delivery = Delivery();

        delivery.Supersede();

        Assert.Multiple(() =>
        {
            Assert.That(delivery.Status, Is.EqualTo(DeliveryStatus.Superseded));
            Assert.That(delivery.ProtectedPayload, Is.Null);
        });
    }

    [Test]
    public void ARetryReturnsTheLetterToTheQueueWithItsPayload()
    {
        var delivery = Delivery();
        delivery.Lease(Now, TimeSpan.FromMinutes(2));

        delivery.ScheduleRetry(Now.AddSeconds(2), "SMTP_UNAVAILABLE");

        Assert.Multiple(() =>
        {
            Assert.That(delivery.Status, Is.EqualTo(DeliveryStatus.Pending));
            Assert.That(delivery.NextAttemptAt, Is.EqualTo(Now.AddSeconds(2)));
            Assert.That(delivery.LastErrorCode, Is.EqualTo("SMTP_UNAVAILABLE"));
            Assert.That(delivery.LeaseId, Is.Null);
            Assert.That(delivery.LeasedUntil, Is.Null);
            Assert.That(delivery.ProtectedPayload, Is.EqualTo("payload"));
            Assert.That(delivery.Attempts, Is.EqualTo(1));
        });
    }

    [TestCase(DeliveryStatus.Sent, null)]
    [TestCase(DeliveryStatus.Failed, "SMTP_PERMANENT_REJECTION")]
    [TestCase(DeliveryStatus.Unknown, "SMTP_OUTCOME_UNKNOWN")]
    public void TheFinalOutcomeReleasesTheLeaseAndErasesThePayload(DeliveryStatus status, string? errorCode)
    {
        var delivery = Delivery();
        delivery.Lease(Now, TimeSpan.FromMinutes(2));

        delivery.Finish(status, errorCode);

        Assert.Multiple(() =>
        {
            Assert.That(delivery.Status, Is.EqualTo(status));
            Assert.That(delivery.LastErrorCode, Is.EqualTo(errorCode));
            Assert.That(delivery.LeaseId, Is.Null);
            Assert.That(delivery.LeasedUntil, Is.Null);
            Assert.That(delivery.ProtectedPayload, Is.Null);
        });
    }

    private static ChallengeDelivery Delivery()
    {
        return new()
        {
            DeliveryId = Guid.NewGuid(),
            ChallengeId = Guid.NewGuid(),
            ProtectedPayload = "payload",
            CreatedAt = Now,
            NextAttemptAt = Now,
            ExpiresAt = Now.AddHours(24),
        };
    }
}
