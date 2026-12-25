namespace Vairas.Authentication.Domain.Tests.Entities;

[TestFixture, Category("Unit")]
public sealed class AuthSessionTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);

    [Test]
    public void AdmissionRequiresEnabledIdentityExactOwnershipAndUnrevokedLifetime()
    {
        var now = DateTimeOffset.UtcNow;
        var i = new Identity { IdentityId = Guid.NewGuid() };
        var s = new AuthSession
        {
            SessionId = Guid.NewGuid(),
            IdentityId = i.IdentityId,
            ExpiresAt = now.AddMinutes(1),
        };
        Assert.That(AuthSession.IsActive(i, s, now), Is.True);
        s.IdentityId = Guid.NewGuid();
        Assert.That(AuthSession.IsActive(i, s, now), Is.False);
        s.IdentityId = i.IdentityId;
        s.RevokedAt = now;
        Assert.That(AuthSession.IsActive(i, s, now), Is.False);
        s.RevokedAt = null;
        s.ExpiresAt = now;
        Assert.That(AuthSession.IsActive(i, s, now), Is.False);
        s.ExpiresAt = now.AddMinutes(1);
        i.SecurityState = SecurityState.Disabled;
        Assert.That(AuthSession.IsActive(i, s, now), Is.False);
        Assert.That(AuthSession.IsActive(null, s, now), Is.False);
        Assert.That(AuthSession.IsActive(i, null, now), Is.False);
    }

    [Test]
    public void RevocationRecordsTheReasonAndTheTime()
    {
        var session = Session(createdAt: Now.AddHours(-1));

        session.Revoke(RevocationReason.UserRevoked, Now);

        Assert.Multiple(() =>
        {
            Assert.That(session.RevokedAt, Is.EqualTo(Now));
            Assert.That(session.RevocationReason, Is.EqualTo(RevocationReason.UserRevoked));
        });
    }

    [Test]
    public void RevocationIsNeverStampedBeforeTheSessionWasCreated()
    {
        // The instance that created the session had a clock running ahead of this one.
        var session = Session(createdAt: Now.AddSeconds(90));

        session.Revoke(RevocationReason.PasswordReset, Now);

        Assert.That(session.RevokedAt, Is.EqualTo(session.CreatedAt));
    }

    [Test]
    public void TheFirstRevocationKeepsItsTimeAndReason()
    {
        var session = Session(createdAt: Now.AddHours(-1));
        session.Revoke(RevocationReason.RefreshReuse, Now);

        session.Revoke(RevocationReason.UserRevoked, Now.AddMinutes(5));

        Assert.Multiple(() =>
        {
            Assert.That(session.RevokedAt, Is.EqualTo(Now));
            Assert.That(session.RevocationReason, Is.EqualTo(RevocationReason.RefreshReuse));
        });
    }

    private static AuthSession Session(DateTimeOffset createdAt)
    {
        return new()
        {
            SessionId = Guid.NewGuid(),
            IdentityId = Guid.NewGuid(),
            CreatedAt = createdAt,
            ExpiresAt = createdAt.AddDays(30),
        };
    }
}
