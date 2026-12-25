namespace Vairas.Authentication.Tests.Security;

[TestFixture, Category("Unit")]
public sealed class AccountThrottleTests
{
    [Test]
    public void AccountThrottlingIsBoundToOperationAndExpires()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        using var throttle = new AccountThrottle(clock);
        for (var i = 0; i < 3; i++)
        {
            throttle.Check("same@example.test", "challenge");
        }

        Assert.That(
            Assert.Catch<VairasBaseException>(() => throttle.Check("same@example.test", "challenge"))!.ToStatusCode(),
            Is.EqualTo(429)
        );
        Assert.DoesNotThrow(() => throttle.Check("same@example.test", "login"));
        Assert.DoesNotThrow(() => throttle.Check("different@example.test", "challenge"));
        clock.Advance(TimeSpan.FromMinutes(16));
        Assert.DoesNotThrow(() => throttle.Check("same@example.test", "challenge"));
    }
}
