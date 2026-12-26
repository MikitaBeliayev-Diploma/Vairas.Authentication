namespace Vairas.Authentication.Domain.Tests.Entities;

[TestFixture, Category("Unit")]
public sealed class RefreshTokenTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);

    [Test]
    public void RevocationIsNeverStampedBeforeTheTokenWasCreated()
    {
        var token = Token(createdAt: Now.AddSeconds(90));

        token.Revoke(Now);

        Assert.That(token.RevokedAt, Is.EqualTo(token.CreatedAt));
    }

    [Test]
    public void TheFirstRevocationKeepsItsTime()
    {
        var token = Token(createdAt: Now.AddHours(-1));
        token.Revoke(Now);

        token.Revoke(Now.AddMinutes(5));

        Assert.That(token.RevokedAt, Is.EqualTo(Now));
    }

    private static RefreshToken Token(DateTimeOffset createdAt)
    {
        return new()
        {
            RefreshTokenId = Guid.NewGuid(),
            SessionId = Guid.NewGuid(),
            CreatedAt = createdAt,
            ExpiresAt = createdAt.AddDays(7),
        };
    }
}
