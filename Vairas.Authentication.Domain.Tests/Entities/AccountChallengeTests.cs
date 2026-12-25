namespace Vairas.Authentication.Domain.Tests.Entities;

[TestFixture, Category("Unit")]
public sealed class AccountChallengeTests
{
    private const string Email = "student@example.test";
    private static readonly DateTimeOffset Now = new(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);

    [Test]
    public void AnOpenUnexpiredChallengeOfTheSameCredentialsIsUsable()
    {
        var identity = Identity();

        Assert.That(Challenge(identity).IsUsableBy(identity, Now), Is.True);
    }

    [TestCase("unknown")]
    [TestCase("disabled")]
    [TestCase("expired")]
    [TestCase("invalidated")]
    [TestCase("consumed")]
    [TestCase("revision")]
    [TestCase("email")]
    public void AChallengeIsNotUsableOnceAnythingItWasIssuedForHasChanged(string scenario)
    {
        var identity = Identity();
        var challenge = Challenge(identity);
        switch (scenario)
        {
            case "disabled":
                identity.SecurityState = SecurityState.Disabled;
                break;
            case "expired":
                challenge.ExpiresAt = Now;
                break;
            case "invalidated":
                challenge.Invalidate(Now);
                break;
            case "consumed":
                challenge.Consume(Now);
                break;
            case "revision":
                identity.AdvanceCredentialRevision();
                break;
            case "email":
                identity.LoginEmail = "changed@example.test";
                break;
        }

        Assert.That(challenge.IsUsableBy(scenario == "unknown" ? null : identity, Now), Is.False);
    }

    [Test]
    public void InvalidatingAgainKeepsTheFirstTime()
    {
        var challenge = Challenge(Identity());
        challenge.Invalidate(Now);

        challenge.Invalidate(Now.AddMinutes(1));

        Assert.Multiple(() =>
        {
            Assert.That(challenge.InvalidatedAt, Is.EqualTo(Now));
            Assert.That(challenge.IsOpen, Is.False);
        });
    }

    [Test]
    public void ConsumingClosesTheChallenge()
    {
        var challenge = Challenge(Identity());

        challenge.Consume(Now);

        Assert.Multiple(() =>
        {
            Assert.That(challenge.ConsumedAt, Is.EqualTo(Now));
            Assert.That(challenge.IsOpen, Is.False);
        });
    }

    private static Identity Identity()
    {
        return new() { IdentityId = Guid.NewGuid(), LoginEmail = Email };
    }

    private static AccountChallenge Challenge(Identity identity)
    {
        return new()
        {
            ChallengeId = Guid.NewGuid(),
            IdentityId = identity.IdentityId,
            Purpose = ChallengePurpose.VerifyEmail,
            LoginEmail = Email,
            CredentialRevision = identity.CredentialRevision,
            CreatedAt = Now.AddMinutes(-1),
            ExpiresAt = Now.AddMinutes(15),
        };
    }
}
