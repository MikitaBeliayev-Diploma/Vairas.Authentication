namespace Vairas.Authentication.Tests.Security;

/// <summary>
/// The token exchange with real keys, signing and password hashing; only the session check is mocked.
/// </summary>
public abstract class TokenExchangeTestBase
{
    protected const string TokenType = "urn:ietf:params:oauth:token-type:access_token";
    protected const string Secret = "synthetic-token-exchange-secret-32-characters";
    private string file = null!;
    private SigningKeys keys = null!;
    private PasswordHasher passwords = null!;
    protected AuthOptions Options = null!;
    protected TokenService Signer = null!;
    protected TokenExchange Exchange = null!;
    protected Mock<IAuthenticationService> Authentication = null!;
    protected readonly Guid Identity = Guid.NewGuid();
    protected readonly Guid Session = Guid.NewGuid();
    protected readonly Guid School = Guid.NewGuid();

    [SetUp]
    public void Setup()
    {
        file = Path.Combine(Path.GetTempPath(), "vairas-exchange-" + Guid.NewGuid().ToString("N") + ".pfx");
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=Synthetic Exchange",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
        File.WriteAllBytes(file, cert.Export(X509ContentType.Pfx));
        Options = new() { SigningCertificatePath = file };
        Options.Delegation.Enabled = true;
        passwords = new();
        var hash = passwords.Hash(Secret);
        foreach (var name in new[] { "chat-backend", "mcp-server", "other" })
        {
            Options.WorkloadClients[name] = new() { SecretHash = hash, AllowTokenExchange = true };
        }

        keys = new(Options);
        Signer = new(Options, keys, passwords, TimeProvider.System);
        Authentication = new();
        Authentication
            .Setup(a => a.ValidateSessionAsync(It.IsAny<ValidateSessionCommand>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                (ValidateSessionCommand r, CancellationToken _) =>
                    new SessionValidationDto(true, r.IdentityId, r.SessionId, DateTimeOffset.UtcNow.AddSeconds(30))
            );
        Exchange = new(
            Options,
            passwords,
            new SubjectTokenReader(Options, keys, TimeProvider.System),
            Signer,
            Authentication.Object,
            TimeProvider.System
        );
    }

    [TearDown]
    public void Cleanup()
    {
        keys.Dispose();
        passwords.Dispose();
        File.Delete(file);
    }

    /// <summary>A user access token as the sign-in issues it.</summary>
    protected string User()
    {
        return Signer.Issue(
            Identity,
            Session,
            DateTimeOffset.UtcNow.AddSeconds(-1),
            DateTimeOffset.UtcNow.AddMinutes(10)
        );
    }

    /// <summary>One exchange request with the fields in the order of the token endpoint.</summary>
    protected Task<IssuedToken> Issue(
        string client,
        string secret,
        string subject,
        string subjectTokenType,
        string? requestedTokenType,
        string resource,
        string scope,
        string school,
        string? lessonAction = null
    )
    {
        return Exchange.IssueAsync(
            new(client, secret, subject, subjectTokenType, requestedTokenType, resource, scope, school, lessonAction),
            default
        );
    }

    /// <summary>The first link: the assistant backend exchanges the user's token for one addressed to the MCP server.</summary>
    protected Task<IssuedToken> First(string? subject = null, string scope = "mcp.context.read mcp.get_my_enrollments")
    {
        return Issue(
            "chat-backend",
            Secret,
            subject ?? User(),
            TokenType,
            null,
            Options.Delegation.McpResource,
            scope,
            School.ToString()
        );
    }

    protected static void Refused(Func<Task> exchange)
    {
        Assert.CatchAsync<VairasBaseException>(async () => await exchange());
    }
}
