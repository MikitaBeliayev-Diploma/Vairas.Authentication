namespace Vairas.Authentication.Business.Tests.Services;

[TestFixture, Category("Unit")]
public sealed class VerifiedEmailServiceTests : ServiceTestBase
{
    private VerifiedEmailService service = null!;

    [SetUp]
    public void CreateService()
    {
        service = new(UnitOfWork.Object, IdentityRepository.Object, Clock);
    }

    [Test]
    public async Task AnEnabledIdentityWithAVerifiedAddressMayBeWrittenTo()
    {
        var identity = GivenIdentity();

        var answer = await service.ReadAsync(identity.IdentityId, default);

        Assert.Multiple(() =>
        {
            Assert.That(answer.IdentityId, Is.EqualTo(identity.IdentityId));
            Assert.That(answer.Eligible, Is.True);
            Assert.That(answer.Email, Is.EqualTo(Email));
            Assert.That(answer.ValidUntil, Is.EqualTo(Now.AddSeconds(30)));
        });
    }

    [TestCase("unknown")]
    [TestCase("unverified")]
    [TestCase("disabled")]
    [TestCase("no-address")]
    [TestCase("verified-in-the-future")]
    public async Task TheAddressIsWithheldUnlessItIsVerifiedAndTheIdentityEnabled(string scenario)
    {
        var identity = GivenIdentity(verified: scenario != "unverified");
        switch (scenario)
        {
            case "disabled":
                identity.SecurityState = SecurityState.Disabled;
                break;
            case "no-address":
                identity.LoginEmail = null;
                break;
            case "verified-in-the-future":
                identity.EmailVerifiedAt = Now.AddSeconds(1);
                break;
        }

        var answer = await service.ReadAsync(scenario == "unknown" ? Guid.NewGuid() : identity.IdentityId, default);

        Assert.Multiple(() =>
        {
            Assert.That(answer.Eligible, Is.False);
            Assert.That(answer.Email, Is.Null);
            Assert.That(answer.ValidUntil, Is.EqualTo(Now.AddSeconds(30)));
        });
    }

    [Test]
    public async Task TheRevisionChangesWithAnythingTheAnswerDependsOn()
    {
        var identity = GivenIdentity();
        var first = (await service.ReadAsync(identity.IdentityId, default)).Revision;
        var repeated = (await service.ReadAsync(identity.IdentityId, default)).Revision;

        identity.SecurityState = SecurityState.Disabled;
        var disabled = (await service.ReadAsync(identity.IdentityId, default)).Revision;
        identity.SecurityState = SecurityState.Enabled;
        identity.LoginEmail = "changed@example.test";
        var readdressed = (await service.ReadAsync(identity.IdentityId, default)).Revision;

        Assert.Multiple(() =>
        {
            Assert.That(repeated, Is.EqualTo(first));
            Assert.That(disabled, Is.Not.EqualTo(first));
            Assert.That(readdressed, Is.Not.EqualTo(first).And.Not.EqualTo(disabled));
        });
    }

    [Test]
    public void AnEmptyIdentityIsRejectedBeforeStartingATransaction()
    {
        Refused<BadRequestException>(() => service.ReadAsync(Guid.Empty, default));
        VerifyNoTransactionStarted();
    }
}
