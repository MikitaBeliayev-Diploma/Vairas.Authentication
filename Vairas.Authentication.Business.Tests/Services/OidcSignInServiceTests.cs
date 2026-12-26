namespace Vairas.Authentication.Business.Tests.Services;

[TestFixture, Category("Unit")]
public sealed class OidcSignInServiceTests : ServiceTestBase
{
    private Mock<IOidcProvider> provider = null!;
    private OidcSignInService service = null!;

    // What the provider answers, and what it was asked.
    private ExternalSubject subject = null!;
    private (string State, string Nonce, string Verifier)? authorization;
    private OidcSecrets? exchangedSecrets;
    private int exchanges;

    [SetUp]
    public void CreateService()
    {
        subject = new(Issuer, "external-subject");
        (authorization, exchangedSecrets, exchanges) = (null, null, 0);

        provider = new();
        provider
            .Setup(x => x.Validate(It.IsAny<string>(), It.IsAny<string>()))
            .Callback(
                (string issuer, string redirectUri) =>
                {
                    if (issuer != Issuer || redirectUri != RedirectUri)
                    {
                        throw new BadRequestException();
                    }
                }
            );
        provider
            .Setup(x =>
                x.AuthorizationUrlAsync(
                    Issuer,
                    RedirectUri,
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(
                (string _, string _, string state, string nonce, string verifier, CancellationToken _) =>
                {
                    authorization = (state, nonce, verifier);
                    return Issuer + "/authorize?state=" + state;
                }
            );
        provider
            .Setup(x =>
                x.ExchangeAsync(
                    Issuer,
                    RedirectUri,
                    It.IsAny<string>(),
                    It.IsAny<OidcSecrets>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(
                (string _, string _, string _, OidcSecrets secrets, CancellationToken _) =>
                {
                    exchanges++;
                    exchangedSecrets = secrets;
                    return subject;
                }
            );

        service = new(
            UnitOfWork.Object,
            IdentityRepository.Object,
            SessionRepository.Object,
            OidcRequestRepository.Object,
            SessionLifecycle,
            provider.Object,
            Protection.Object,
            Clock
        );
    }

    private Task<OidcStartDto> Begin(OidcPurpose purpose = OidcPurpose.Login, UserActor? actor = null)
    {
        return service.BeginAsync(new(Issuer, RedirectUri, purpose, Browser), actor, default);
    }

    private Task<TokenPairDto> Callback(string state, string browser = Browser)
    {
        return service.CompleteAsync(new("provider-code", state, browser), Audit, default);
    }

    [Test]
    public async Task OidcLoginPersistsBrowserPkceNonceBindingAndCreatesExternalIdentityWithoutEmail()
    {
        var started = await Begin();
        var pending = OidcRequests.Single();
        Assert.Multiple(() =>
        {
            Assert.That(started.AuthorizationUrl, Does.Contain(started.State));
            Assert.That(pending.StateDigest, Is.EqualTo(OpaqueSecret.Digest(started.State)));
            Assert.That(pending.BrowserDigest, Is.EqualTo(OpaqueSecret.Digest(Browser)));
            Assert.That(pending.ExpiresAt, Is.EqualTo(Now.AddMinutes(10)));
        });
        var pair = await Callback(started.State);
        Assert.Multiple(() =>
        {
            Assert.That(Identities.Single().LoginEmail, Is.Null);
            Assert.That(ExternalIdentities.Single().IdentityId, Is.EqualTo(pair.IdentityId));
            Assert.That(Sessions.Single().AuthMethod, Is.EqualTo(AuthMethod.Oidc));
            Assert.That(
                exchangedSecrets,
                Is.EqualTo(new OidcSecrets(authorization!.Value.Verifier, authorization.Value.Nonce))
            );
            Assert.That(pending.ConsumedAt, Is.EqualTo(Now));
        });
        Refused<UnauthorizedException>(() => Callback(started.State));
        Assert.That(exchanges, Is.EqualTo(1));
    }

    [Test]
    public async Task ExistingExternalSubjectReturnsSameIdentityWithoutDuplicateLink()
    {
        var identity = GivenIdentity();
        GivenExternalIdentity(identity.IdentityId, subject);
        var started = await Begin();
        var pair = await Callback(started.State);
        Assert.Multiple(() =>
        {
            Assert.That(pair.IdentityId, Is.EqualTo(identity.IdentityId));
            Assert.That(Identities, Has.Count.EqualTo(1));
            Assert.That(ExternalIdentities, Has.Count.EqualTo(1));
        });
    }

    [TestCase("expired"), TestCase("browser"), TestCase("missing"), TestCase("nonce")]
    public async Task OidcInvalidCorrelationIsDeniedBeforeProviderExchange(string scenario)
    {
        var started = await Begin();
        if (scenario == "expired")
        {
            Clock.Advance(TimeSpan.FromMinutes(10));
        }

        if (scenario == "nonce")
        {
            OidcRequests.Single().NonceDigest = OpaqueSecret.Digest("tampered");
        }

        Refused<UnauthorizedException>(() =>
            Callback(scenario == "missing" ? Secret : started.State, scenario == "browser" ? Secret : Browser)
        );
        Assert.Multiple(() =>
        {
            Assert.That(exchanges, Is.Zero);
            Assert.That(Sessions, Is.Empty);
        });
    }

    [Test]
    public async Task OidcProviderFailureLeavesClaimConsumedSoCodeCannotBeReplayed()
    {
        var started = await Begin();
        provider
            .Setup(x =>
                x.ExchangeAsync(
                    Issuer,
                    RedirectUri,
                    It.IsAny<string>(),
                    It.IsAny<OidcSecrets>(),
                    It.IsAny<CancellationToken>()
                )
            )
            .Callback(() => exchanges++)
            .ThrowsAsync(new ServiceUnavailableException());
        Refused<ServiceUnavailableException>(() => Callback(started.State));
        Refused<UnauthorizedException>(() => Callback(started.State));
        Assert.Multiple(() =>
        {
            Assert.That(OidcRequests.Single().ConsumedAt, Is.EqualTo(Now));
            Assert.That(exchanges, Is.EqualTo(1));
            Assert.That(Identities, Is.Empty);
        });
    }

    [TestCase("wrong-issuer"), TestCase("empty-subject"), TestCase("long-subject"), TestCase("disabled")]
    public async Task OidcUntrustedSubjectOrDisabledIdentityCannotCreateSession(string scenario)
    {
        if (scenario == "disabled")
        {
            var identity = GivenIdentity();
            identity.SecurityState = SecurityState.Disabled;
            GivenExternalIdentity(identity.IdentityId, subject);
        }
        else
        {
            subject = scenario switch
            {
                "wrong-issuer" => new("https://other.test", "subject"),
                "empty-subject" => new(Issuer, ""),
                _ => new(Issuer, new string('x', 256)),
            };
        }

        var started = await Begin();
        Refused<UnauthorizedException>(() => Callback(started.State));
        Assert.That(Sessions, Is.Empty);
    }

    [TestCase(false), TestCase(true)]
    public async Task ExplicitOidcLinkBindsToCurrentIdentityAndDoesNotDuplicateExistingBinding(bool alreadyLinked)
    {
        var identity = GivenIdentity();
        var caller = GivenSession(identity.IdentityId);
        if (alreadyLinked)
        {
            GivenExternalIdentity(identity.IdentityId, subject);
        }

        var started = await Begin(OidcPurpose.Link, new(identity.IdentityId, caller.SessionId));
        var pair = await Callback(started.State);
        Assert.Multiple(() =>
        {
            Assert.That(pair.IdentityId, Is.EqualTo(identity.IdentityId));
            Assert.That(ExternalIdentities, Has.Count.EqualTo(1));
            Assert.That(OidcRequests.Single().LinkSessionId, Is.EqualTo(caller.SessionId));
        });
    }

    [TestCase("foreign-subject", typeof(ConflictException))]
    [TestCase("caller-revoked", typeof(UnauthorizedException))]
    [TestCase("identity-disabled", typeof(UnauthorizedException))]
    public async Task OidcLinkRechecksCurrentSessionAndRejectsSubjectOwnedByAnotherIdentity(string scenario, Type error)
    {
        var identity = GivenIdentity();
        var caller = GivenSession(identity.IdentityId);
        var started = await Begin(OidcPurpose.Link, new(identity.IdentityId, caller.SessionId));
        if (scenario == "foreign-subject")
        {
            GivenExternalIdentity(Guid.NewGuid(), subject);
        }

        if (scenario == "caller-revoked")
        {
            caller.RevokedAt = Now;
        }

        if (scenario == "identity-disabled")
        {
            identity.SecurityState = SecurityState.Disabled;
        }

        Refused(error, () => Callback(started.State));
        Assert.That(Sessions, Has.Count.EqualTo(1));
    }

    [Test]
    public void OidcLinkRequiresActiveLocalActor()
    {
        Refused<UnauthorizedException>(() => Begin(OidcPurpose.Link));
        var identity = GivenIdentity();
        var caller = GivenSession(identity.IdentityId, 0);
        Refused<UnauthorizedException>(() => Begin(OidcPurpose.Link, new(identity.IdentityId, caller.SessionId)));
        Assert.That(OidcRequests, Is.Empty);
    }

    [Test]
    public void UnconfiguredIssuerOrRedirectAddressIsRefusedBeforeAnythingIsStored()
    {
        Refused<BadRequestException>(() =>
            service.BeginAsync(new("https://evil.test", RedirectUri, OidcPurpose.Login, Browser), null, default)
        );
        Refused<BadRequestException>(() =>
            service.BeginAsync(new(Issuer, "https://evil.test/callback", OidcPurpose.Login, Browser), null, default)
        );
        VerifyNoTransactionStarted();
    }

    [Test]
    public void MalformedRequestsAreRejectedBeforeStartingTransactions()
    {
        Refused<BadRequestException>(() =>
            service.BeginAsync(new(Issuer, RedirectUri, OidcPurpose.Login, "short"), null, default)
        );
        Refused<BadRequestException>(() => service.CompleteAsync(new("", Secret, Browser), Audit, default));
        Refused<BadRequestException>(() => service.CompleteAsync(new("code", "short", Browser), Audit, default));
        Refused<BadRequestException>(() => service.CompleteAsync(new("code", Secret, "short"), Audit, default));
        VerifyNoTransactionStarted();
    }
}
