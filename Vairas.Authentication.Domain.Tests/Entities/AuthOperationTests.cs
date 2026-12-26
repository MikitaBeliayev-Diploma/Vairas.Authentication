namespace Vairas.Authentication.Domain.Tests.Entities;

[TestFixture, Category("Unit")]
public sealed class AuthOperationTests
{
    [Test]
    public void ASucceededRevocationOfTheCallersOwnSessionIsASelfRevocation()
    {
        var session = Guid.NewGuid();
        var operation = Operation(source: session, target: session);

        Assert.Multiple(() =>
        {
            Assert.That(operation.Succeeded, Is.True);
            Assert.That(operation.IsSelfRevocationOf(session), Is.True);
            Assert.That(operation.IsSelfRevocationOf(Guid.NewGuid()), Is.False);
        });
    }

    [Test]
    public void RevokingAnotherSessionIsNotASelfRevocation()
    {
        var session = Guid.NewGuid();

        Assert.That(Operation(source: session, target: Guid.NewGuid()).IsSelfRevocationOf(session), Is.False);
    }

    [Test]
    public void ARejectedRevocationIsNotASelfRevocation()
    {
        var session = Guid.NewGuid();
        var operation = Operation(source: session, target: session);
        operation.OutcomeStatus = OperationOutcomes.NotFound;

        Assert.Multiple(() =>
        {
            Assert.That(operation.Succeeded, Is.False);
            Assert.That(operation.IsSelfRevocationOf(session), Is.False);
        });
    }

    private static AuthOperation Operation(Guid source, Guid target)
    {
        return new()
        {
            OperationId = Guid.NewGuid(),
            IdentityId = Guid.NewGuid(),
            SourceSessionId = source,
            TargetSessionId = target,
        };
    }
}
