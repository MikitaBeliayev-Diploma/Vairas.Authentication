namespace Vairas.Authentication.Tests.Security;

[TestFixture, Category("Unit")]
public sealed class PasswordHasherTests
{
    [Test]
    public void PasswordsUseSaltedArgon2idAndPreserveExactInput()
    {
        using var hasher = new PasswordHasher();
        var first = hasher.Hash(" password with spaces ");
        var second = hasher.Hash(" password with spaces ");
        Assert.That(first, Does.StartWith("$argon2id$").And.Contain("m=65536,t=3,p=1"));
        Assert.That(second, Is.Not.EqualTo(first));
        Assert.That(hasher.Verify(first, " password with spaces "), Is.True);
        Assert.That(hasher.Verify(first, "password with spaces"), Is.False);
        Assert.That(hasher.Verify("not-an-encoded-hash", "password"), Is.False);
        Assert.DoesNotThrow(() => hasher.DummyVerify("unknown"));
    }
}
