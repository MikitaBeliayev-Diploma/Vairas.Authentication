namespace Vairas.Authentication.Tests.Infrastructure;

/// <summary>The running service, its database and the calls the tests make to it.</summary>
public sealed class TestEnvironment : IAsyncDisposable
{
    public const string Password = "Valid passphrase 2026";
    public const string BaseAddress = "https://localhost:7100";
    public const string OidcIssuer = "https://issuer.test";
    public const string OidcRedirectUri = "https://frontend.test/oidc/callback";
    private const string CertificatePassword = "test-only";

    public TestDatabase Database { get; } = new();
    public OidcProviderHandler Oidc { get; } = new();
    public string WorkloadSecret { get; } = OpaqueSecret.Generate();
    public string Temp { get; } = Path.Combine(Path.GetTempPath(), "vairas-auth-tests-" + Guid.NewGuid().ToString("N"));
    public TestApiFactory Factory { get; private set; } = null!;
    public HttpClient Client { get; private set; } = null!;

    /// <summary>The repository folder of the service.</summary>
    public static string Root => Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../.."));

    public async Task StartAsync()
    {
        await Database.StartAsync();
        await using (var db = OwnerDb())
        {
            await db.Database.MigrateAsync();
        }

        await Database.ApplyRuntimeGrantsAsync();
        Directory.CreateDirectory(Temp);
        var certificatePath = Path.Combine(Temp, "signing.pfx");
        using (var rsa = RSA.Create(2048))
        {
            var request = new CertificateRequest(
                "CN=Vairas-Test",
                rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            );
            using var certificate = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1),
                DateTimeOffset.UtcNow.AddDays(2)
            );
            await File.WriteAllBytesAsync(
                certificatePath,
                certificate.Export(X509ContentType.Pfx, CertificatePassword)
            );
        }

        using var hasher = new PasswordHasher();
        var settings = new Dictionary<string, string?>
        {
            ["Authentication:SigningCertificatePath"] = certificatePath,
            ["Authentication:SigningCertificatePassword"] = CertificatePassword,
            ["Authentication:WorkloadClients:user-management:SecretHash"] = hasher.Hash(WorkloadSecret),
            ["Authentication:WorkloadClients:user-management:Scopes:0"] = "identity.validate",
            ["Authentication:WorkloadClients:user-management:Scopes:1"] = "school.profile-provisioning",
            ["Authentication:WorkloadClients:user-management:Scopes:2"] = "confirmations.validate",
            ["Authentication:WorkloadClients:reader:SecretHash"] = hasher.Hash(WorkloadSecret),
            ["Authentication:WorkloadClients:reader:Scopes:0"] = "profiles.status.read",
            ["Authentication:BrowserOrigins:0"] = "https://frontend.test",
            ["Authentication:OidcProviders:test:Issuer"] = OidcIssuer,
            ["Authentication:OidcProviders:test:ClientId"] = "test-client",
            ["Authentication:OidcProviders:test:ClientSecret"] = "test-client-secret",
            ["Authentication:OidcProviders:test:RedirectUris:0"] = OidcRedirectUri,
            ["Protection:KeyRingPath"] = Path.Combine(Temp, "keys"),
            ["Protection:CertificatePath"] = certificatePath,
            ["Protection:CertificatePassword"] = CertificatePassword,
            ["Smtp:Sender"] = "auth@example.test",
            ["Smtp:ChallengePage"] = "https://frontend.test/auth/challenge",
            ["Smtp:WorkerEnabled"] = "false",
            ["RateLimits:RequestsPerMinute"] = "10000",
        };
        Factory = new(Database.RuntimeConnection, settings, Oidc);
        Client = CreateClient(Factory);
    }

    /// <summary>A client that keeps no cookies: a test sends the ones it means to send.</summary>
    public static HttpClient CreateClient(WebApplicationFactory<Program> factory)
    {
        return factory.CreateClient(new() { BaseAddress = new Uri(BaseAddress), HandleCookies = false });
    }

    public Task ResetAsync()
    {
        return TestDatabase.ExecuteAsync(
            Database.OwnerConnection,
            "TRUNCATE challenge_delivery,auth_operation,security_event,oidc_request,account_challenge,refresh_token,auth_session,external_identity,password_credential,identity CASCADE"
        );
    }

    /// <summary>A context with the owner's rights, for looking at what the service stored.</summary>
    public AuthDbContext OwnerDb()
    {
        return new(new DbContextOptionsBuilder<AuthDbContext>().UseNpgsql(Database.OwnerConnection).Options);
    }

    public static string NewEmail()
    {
        return Guid.NewGuid().ToString("N") + "@example.test";
    }

    public Task<HttpResponseMessage> PostAsync(
        string path,
        object? body = null,
        string? bearer = null,
        string? cookie = null,
        Guid? operationId = null
    )
    {
        var request = new HttpRequestMessage(HttpMethod.Post, path);
        if (body is not null)
        {
            request.Content = JsonContent.Create(body);
        }

        if (bearer is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        }

        if (cookie is not null)
        {
            request.Headers.Add("Cookie", cookie);
        }

        if (operationId is not null)
        {
            request.Headers.Add("Idempotency-Key", operationId.Value.ToString("D"));
        }

        return Client.SendAsync(request);
    }

    public Task<HttpResponseMessage> RegisterAsync(string email, string password = Password)
    {
        return PostAsync("/api/v1/auth/registrations", new { email, password });
    }

    public Task<HttpResponseMessage> LoginAsync(string email, string password = Password)
    {
        return PostAsync("/api/v1/auth/login", new { email, password });
    }

    public Task<HttpResponseMessage> RefreshAsync(string refreshToken)
    {
        return PostAsync("/api/v1/auth/refresh", new { refreshToken });
    }

    public Task<HttpResponseMessage> RequestChallengeAsync(string email, string purpose)
    {
        return PostAsync("/api/v1/auth/challenges", new { email, purpose });
    }

    public Task<HttpResponseMessage> CompleteChallengeAsync(string challengeToken, string? newPassword = null)
    {
        object body = newPassword is null ? new { challengeToken } : new { challengeToken, newPassword };
        return PostAsync("/api/v1/auth/challenges/completion", body);
    }

    /// <summary>The caller asks to revoke a session, under the given idempotency key.</summary>
    public Task<HttpResponseMessage> RevokeAsync(TokenPairResponse caller, Guid sessionId, Guid operationId)
    {
        return PostAsync(
            $"/api/v1/auth/sessions/{sessionId:D}/revocation",
            bearer: caller.AccessToken,
            operationId: operationId
        );
    }

    /// <summary>What another service is told about the session.</summary>
    public async Task<SessionValidationResponse> ValidateAsync(Guid identityId, Guid sessionId)
    {
        using var response = await PostAsync(
            "/internal/v1/sessions/validate",
            new SessionValidationRequest(identityId, sessionId),
            bearer: await WorkloadTokenAsync()
        );
        return await ReadAsync<SessionValidationResponse>(response);
    }

    public async Task<TokenPairResponse> SignInAsync(string email, string password = Password)
    {
        using var response = await LoginAsync(email, password);
        return await ReadAsync<TokenPairResponse>(response);
    }

    /// <summary>A registered user with a verified address and one session.</summary>
    public async Task<(string Email, TokenPairResponse Pair)> UserAsync()
    {
        var email = NewEmail();
        using var registration = await RegisterAsync(email);
        await ExpectAsync(registration, HttpStatusCode.Accepted);
        var mail = await MailAsync(email);
        using var completion = await CompleteChallengeAsync(mail.Token);
        await ExpectAsync(completion, HttpStatusCode.OK);
        return (email, await SignInAsync(email));
    }

    /// <summary>The letter queued for the open challenge of this address, read as the mail worker would read it.</summary>
    public async Task<ChallengeMail> MailAsync(string email, ChallengePurpose purpose = ChallengePurpose.VerifyEmail)
    {
        await using var db = OwnerDb();
        var row = await (
            from c in db.Challenges
            join d in db.Deliveries on c.ChallengeId equals d.ChallengeId
            where c.LoginEmail == email && c.Purpose == purpose && c.InvalidatedAt == null && c.ConsumedAt == null
            select d
        ).SingleAsync();
        var protector = Factory.Services.GetRequiredService<ISecretProtector>();
        return JsonSerializer.Deserialize<ChallengeMail>(
            protector.Unprotect(ProtectionPurposes.Mail, row.ProtectedPayload!)
        )!;
    }

    public async Task<string> WorkloadTokenAsync(string client = "user-management", string scope = "identity.validate")
    {
        using var response = await TokenAsync(client, scope);
        return (await ReadAsync<WorkloadTokenResponse>(response)).AccessToken;
    }

    public Task<HttpResponseMessage> TokenAsync(string client, string scope, string grantType = "client_credentials")
    {
        return Client.PostAsync(
            "/connect/token",
            new FormUrlEncodedContent(
                new Dictionary<string, string>
                {
                    ["grant_type"] = grantType,
                    ["client_id"] = client,
                    ["client_secret"] = WorkloadSecret,
                    ["scope"] = scope,
                }
            )
        );
    }

    public static async Task ExpectAsync(HttpResponseMessage response, HttpStatusCode status)
    {
        Assert.That(response.StatusCode, Is.EqualTo(status), await response.Content.ReadAsStringAsync());
    }

    public static async Task<T> ReadAsync<T>(HttpResponseMessage response)
    {
        await ExpectAsync(response, HttpStatusCode.OK);
        return (await response.Content.ReadFromJsonAsync<T>())!;
    }

    public async ValueTask DisposeAsync()
    {
        Client?.Dispose();
        if (Factory is not null)
        {
            await Factory.DisposeAsync();
        }

        Oidc.Dispose();
        await Database.DisposeAsync();
        // Certificate/key files are synthetic test artifacts retained in the reported temp directory.
    }
}
