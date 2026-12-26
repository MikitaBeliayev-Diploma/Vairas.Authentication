namespace Vairas.Authentication.Domain.Tests.Entities;

[TestFixture, Category("Unit")]
public sealed class OidcRequestTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);

    [Test]
    public void ARequestIsClaimableUntilItExpires()
    {
        var request = Request();

        Assert.Multiple(() =>
        {
            Assert.That(request.IsClaimable(Now), Is.True);
            Assert.That(request.IsClaimable(request.ExpiresAt), Is.False);
        });
    }

    [Test]
    public void AConsumedRequestCannotBeClaimedAgain()
    {
        var request = Request();

        request.Consume(Now);

        Assert.Multiple(() =>
        {
            Assert.That(request.ConsumedAt, Is.EqualTo(Now));
            Assert.That(request.IsClaimable(Now), Is.False);
        });
    }

    private static OidcRequest Request()
    {
        return new()
        {
            RequestId = Guid.NewGuid(),
            CreatedAt = Now,
            ExpiresAt = Now.AddMinutes(10),
        };
    }
}
