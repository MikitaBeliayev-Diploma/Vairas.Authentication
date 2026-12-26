namespace Vairas.Authentication.Domain.Tests.Entities;

[TestFixture, Category("Unit")]
public sealed class IdentityTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);

    [Test]
    public void ANewIdentityIsEnabledUnverifiedAndAtTheFirstRevision()
    {
        var identity = new Identity { IdentityId = Guid.NewGuid() };

        Assert.Multiple(() =>
        {
            Assert.That(identity.IsEnabled, Is.True);
            Assert.That(identity.HasVerifiedEmail, Is.False);
            Assert.That(identity.CredentialRevision, Is.EqualTo(1));
        });
    }

    [Test]
    public void VerifyingTheAddressAgainKeepsTheFirstTime()
    {
        var identity = new Identity { IdentityId = Guid.NewGuid() };
        identity.VerifyEmail(Now);

        identity.VerifyEmail(Now.AddDays(1));

        Assert.Multiple(() =>
        {
            Assert.That(identity.HasVerifiedEmail, Is.True);
            Assert.That(identity.EmailVerifiedAt, Is.EqualTo(Now));
        });
    }

    [Test]
    public void ADisabledIdentityIsNotEnabled()
    {
        var identity = new Identity { IdentityId = Guid.NewGuid(), SecurityState = SecurityState.Disabled };

        Assert.That(identity.IsEnabled, Is.False);
    }

    [Test]
    public void ChangingTheCredentialsAdvancesTheRevision()
    {
        var identity = new Identity { IdentityId = Guid.NewGuid() };

        identity.AdvanceCredentialRevision();

        Assert.That(identity.CredentialRevision, Is.EqualTo(2));
    }
}
