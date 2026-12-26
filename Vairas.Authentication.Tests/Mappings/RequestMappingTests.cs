namespace Vairas.Authentication.Tests.Mappings;

/// <summary>
/// The purpose arrives as text and becomes an enumeration in the mapping. Only the exact names are accepted, so
/// a number or another letter case never reaches the business layer.
/// </summary>
[TestFixture, Category("Unit")]
public sealed class RequestMappingTests
{
    private const string Email = "student@example.test";
    private const string Issuer = "https://issuer.test";
    private const string RedirectUri = "https://client.test/callback";

    [TestCase("VerifyEmail", ChallengePurpose.VerifyEmail)]
    [TestCase("ResetPassword", ChallengePurpose.ResetPassword)]
    public void ChallengePurposeIsMappedByItsExactName(string purpose, ChallengePurpose expected)
    {
        Assert.That(
            new ChallengeRequest(Email, purpose).ToCommand(),
            Is.EqualTo(new RequestChallengeCommand(Email, expected))
        );
    }

    [TestCase("Other")]
    [TestCase("verifyemail")]
    [TestCase("0")]
    [TestCase("")]
    public void UnknownChallengePurposeIsAMalformedRequest(string purpose)
    {
        Assert.Throws<BadRequestException>(() => new ChallengeRequest(Email, purpose).ToCommand());
    }

    [TestCase("Login", OidcPurpose.Login)]
    [TestCase("Link", OidcPurpose.Link)]
    public void OidcPurposeIsMappedByItsExactName(string purpose, OidcPurpose expected)
    {
        Assert.That(
            new OidcStartRequest(Issuer, RedirectUri, purpose).ToCommand("browser"),
            Is.EqualTo(new BeginOidcCommand(Issuer, RedirectUri, expected, "browser"))
        );
    }

    [TestCase("Other")]
    [TestCase("login")]
    [TestCase("1")]
    [TestCase("")]
    public void UnknownOidcPurposeIsAMalformedRequest(string purpose)
    {
        Assert.Throws<BadRequestException>(() =>
            new OidcStartRequest(Issuer, RedirectUri, purpose).ToCommand("browser")
        );
    }
}
