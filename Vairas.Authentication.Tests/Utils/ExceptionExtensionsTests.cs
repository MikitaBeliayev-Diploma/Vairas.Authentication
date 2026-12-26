namespace Vairas.Authentication.Tests.Utils;

/// <summary>What each expected error means over HTTP; clients tell errors apart by these statuses and codes.</summary>
[TestFixture, Category("Unit")]
public sealed class ExceptionExtensionsTests
{
    private static IEnumerable<TestCaseData> ExpectedErrors()
    {
        yield return new TestCaseData(new BadRequestException(), 400, "VALIDATION_FAILED");
        yield return new TestCaseData(new UnauthorizedException(), 401, "AUTHENTICATION_FAILED");
        yield return new TestCaseData(new ForbiddenException(), 403, "ACCESS_DENIED");
        yield return new TestCaseData(new NotFoundException(), 404, "NOT_FOUND");
        yield return new TestCaseData(new ConflictException(), 409, "OPERATION_CONFLICT");
        yield return new TestCaseData(new UnprocessableEntityException(), 422, "BUSINESS_RULE_REJECTED");
        yield return new TestCaseData(new TooManyRequestsException(), 429, "RATE_LIMITED");
        yield return new TestCaseData(new ServiceUnavailableException(), 503, "DEPENDENCY_UNAVAILABLE");
        yield return new TestCaseData(
            new TokenExchangeException(TokenExchangeError.InvalidGrant),
            400,
            "INVALID_GRANT"
        );
        yield return new TestCaseData(
            new TokenExchangeException(TokenExchangeError.InvalidScope),
            400,
            "INVALID_SCOPE"
        );
        yield return new TestCaseData(
            new TokenExchangeException(TokenExchangeError.InvalidTarget),
            400,
            "INVALID_TARGET"
        );
        yield return new TestCaseData(
            new TokenExchangeException(TokenExchangeError.UnsupportedGrantType),
            400,
            "UNSUPPORTED_GRANT_TYPE"
        );
    }

    [TestCaseSource(nameof(ExpectedErrors))]
    public void EveryExpectedErrorHasOneStatusAndOneCode(VairasBaseException exception, int status, string code)
    {
        Assert.Multiple(() =>
        {
            Assert.That(exception.ToStatusCode(), Is.EqualTo(status));
            Assert.That(exception.ToErrorCode(), Is.EqualTo(code));
        });
    }

    [TestCase(TokenExchangeError.InvalidGrant, "invalid_grant")]
    [TestCase(TokenExchangeError.InvalidScope, "invalid_scope")]
    [TestCase(TokenExchangeError.InvalidTarget, "invalid_target")]
    [TestCase(TokenExchangeError.UnsupportedGrantType, "unsupported_grant_type")]
    public void ARefusedExchangeNamesItsReasonInTheOAuthError(TokenExchangeError error, string expected)
    {
        Assert.That(new TokenExchangeException(error).ToOAuthError(400), Is.EqualTo(expected));
    }

    [Test]
    public void OtherErrorsOfTheTokenEndpointMapToTheStandardOAuthErrors()
    {
        Assert.Multiple(() =>
        {
            // An unknown client and a wrong secret are indistinguishable.
            Assert.That(new UnauthorizedException().ToOAuthError(401), Is.EqualTo("invalid_client"));
            Assert.That(new BadRequestException().ToOAuthError(400), Is.EqualTo("invalid_request"));
            Assert.That(new BadHttpRequestException("malformed").ToOAuthError(400), Is.EqualTo("invalid_request"));
            Assert.That(new ConflictException().ToOAuthError(409), Is.EqualTo("invalid_grant"));
        });
    }

    [Test]
    public void TheMessageOfARefusedExchangeSaysNothingAboutTheReason()
    {
        Assert.That(
            new TokenExchangeException(TokenExchangeError.InvalidScope).Message,
            Is.EqualTo("The requested token exchange is not permitted.")
        );
    }
}
