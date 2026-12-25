namespace Vairas.Authentication.Tests.Api;

[TestFixture, Category("Integration"), NonParallelizable]
public sealed class ServiceEndpointTests : IntegrationTestBase
{
    [Test]
    public async Task DiscoveryAndJwksNeverPublishPrivateKeyOrUnsupportedLoginGrants()
    {
        var discovery = await Env.Client.GetStringAsync("/.well-known/openid-configuration");
        Assert.That(
            discovery,
            Does.Contain("client_credentials").And.Not.Contain("authorization_endpoint").And.Not.Contain("password")
        );
        using var jwks = JsonDocument.Parse(await Env.Client.GetStringAsync("/.well-known/jwks.json"));
        var key = jwks.RootElement.GetProperty("keys")[0];
        Assert.That(key.GetProperty("alg").GetString(), Is.EqualTo("RS256"));
        Assert.That(key.TryGetProperty("d", out _), Is.False);
        Assert.That((await Env.Client.GetAsync("/health/ready")).StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }

    [Test]
    public async Task GeneratedOpenApiHasAllCanonicalOperationsAndPassesMicrosoftValidation()
    {
        var json = await Env.Client.GetStringAsync("/openapi/v1.json");
        var parsed = OpenApiDocument.Parse(json, "json");
        Assert.That(parsed.Diagnostic!.Errors, Is.Empty);
        var document = parsed.Document ?? throw new AssertionException("OpenAPI document was not parsed.");
        var errors = document.Validate(ValidationRuleSet.GetDefaultRuleSet()).ToArray();
        Assert.That(errors, Is.Empty, string.Join(Environment.NewLine, errors.Select(e => e.ToString())));
        Assert.That(document.Paths.Count, Is.EqualTo(13));
        Assert.That(document.Paths.ContainsKey("/.well-known/jwks.json"), Is.True);
        Assert.That(document.Components!.Schemas!["CredentialsRequest"].Properties!["password"].WriteOnly, Is.True);
        Assert.That(
            document.Paths["/internal/v1/sessions/validate"].Operations![HttpMethod.Post].Security![0].Single().Value,
            Does.Contain("identity.validate")
        );
        Assert.That(
            document
                .Paths["/api/v1/auth/sessions/{sessionId}/revocation"]
                .Operations![HttpMethod.Post]
                .Parameters!.Single(p => p.Name == "Idempotency-Key")
                .Required,
            Is.True
        );
        Directory.CreateDirectory(Path.Combine(TestEnvironment.Root, ".cache"));
        await File.WriteAllTextAsync(Path.Combine(TestEnvironment.Root, ".cache", "authentication.openapi.json"), json);
    }

    [Test]
    public async Task RunningApplicationReadinessTracksSigningWindowAndRemainingTokenLifetime()
    {
        var initial = DateTimeOffset.UtcNow;
        var now = initial;
        // The clock has to go back as well as forward, which FakeTimeProvider does not allow.
        var clock = new Mock<TimeProvider> { CallBase = true };
        clock.Setup(x => x.GetUtcNow()).Returns(() => now);
        await using var factory = Env.Factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<TimeProvider>();
                services.AddSingleton(clock.Object);
            })
        );
        using var client = TestEnvironment.CreateClient(factory);

        using var healthy = await client.GetAsync("/health/ready");
        Assert.That(healthy.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        foreach (var instant in new[] { initial.AddDays(2).AddMinutes(-5), initial.AddDays(3), initial.AddDays(-2) })
        {
            now = instant;
            using var unhealthy = await client.GetAsync("/health/ready");
            Assert.That(
                unhealthy.StatusCode,
                Is.EqualTo(HttpStatusCode.ServiceUnavailable),
                $"Signing clock: {instant:O}"
            );
        }
    }

    // Development hosts validate the container when it is built: every registered service must be constructible
    // and no singleton may hold a scoped service. The test host does not do this by default.
    [Test]
    public async Task ServiceContainerPassesBuildAndScopeValidation()
    {
        await using var factory = Env.Factory.WithWebHostBuilder(builder =>
            builder.UseDefaultServiceProvider(options =>
            {
                options.ValidateOnBuild = true;
                options.ValidateScopes = true;
            })
        );
        using var client = TestEnvironment.CreateClient(factory);

        using var response = await client.GetAsync("/health/ready");

        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }

    // The service refuses to start without a connection string instead of failing at the first query.
    [TestCase("")]
    [TestCase("   ")]
    public void BlankConnectionStringStopsTheServiceAtStartup(string connection)
    {
        using var factory = Env.Factory.WithWebHostBuilder(builder =>
            builder.UseSetting("ConnectionStrings:" + ConfigurationConstants.ConnectionStringName, connection)
        );

        var error = Assert.Catch(() => factory.CreateClient());

        Assert.That(error!.ToString(), Does.Contain("is not configured"));
    }

    [Test]
    public async Task LivenessDoesNotDependOnTheDatabaseOrTheKeys()
    {
        using var response = await Env.Client.GetAsync("/health/live");
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }
}
