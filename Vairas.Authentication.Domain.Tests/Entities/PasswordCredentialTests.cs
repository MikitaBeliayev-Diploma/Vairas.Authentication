namespace Vairas.Authentication.Domain.Tests.Entities;

[TestFixture, Category("Unit")]
public sealed class PasswordCredentialTests
{
    [Test]
    public void ChangingThePasswordReplacesTheHashAndRecordsTheTime()
    {
        var now = new DateTimeOffset(2026, 11, 24, 12, 0, 0, TimeSpan.Zero);
        var credential = new PasswordCredential
        {
            IdentityId = Guid.NewGuid(),
            PasswordHash = "old",
            ChangedAt = now.AddDays(-1),
        };

        credential.Change("new", now);

        Assert.Multiple(() =>
        {
            Assert.That(credential.PasswordHash, Is.EqualTo("new"));
            Assert.That(credential.ChangedAt, Is.EqualTo(now));
        });
    }
}
