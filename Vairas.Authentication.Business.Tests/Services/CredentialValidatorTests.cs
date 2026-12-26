namespace Vairas.Authentication.Business.Tests.Services;

[TestFixture, Category("Unit")]
public sealed class CredentialValidatorTests
{
    [
        TestCase(null),
        TestCase(""),
        TestCase("missing-at"),
        TestCase("Display <a@example.test>"),
        TestCase("a\n@example.test"),
        TestCase("ü@example.test")
    ]
    public void RejectsInvalidCredentialEmail(string? value)
    {
        Assert.Throws<BadRequestException>(() => CredentialValidator.NormalizeEmail(value));
    }

    [Test]
    public void NormalizesLoginEmailOnly()
    {
        Assert.That(CredentialValidator.NormalizeEmail("  A@Example.Test  "), Is.EqualTo("a@example.test"));
    }

    [TestCase(null), TestCase(""), TestCase("too short")]
    public void RejectsShortRegistrationPasswords(string? value)
    {
        Assert.Throws<BadRequestException>(() => CredentialValidator.ValidatePassword(value, creating: true));
    }

    [Test]
    public void AcceptsExactUnicodeAndSpacesWithoutTruncation()
    {
        Assert.DoesNotThrow(() => CredentialValidator.ValidatePassword("  пароль with spaces  ", creating: true));
    }

    [Test]
    public void RejectsOversizedPasswords()
    {
        Assert.Throws<BadRequestException>(() =>
            CredentialValidator.ValidatePassword(new string('x', 129), creating: false)
        );
    }

    [TestCase(null), TestCase(""), TestCase("short"), TestCase("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")]
    public void RejectsMalformedOpaqueCredentials(string? value)
    {
        Assert.Throws<BadRequestException>(() => CredentialValidator.ValidateSecret(value));
    }
}
