namespace Vairas.Authentication.Tests.Api;

[TestFixture, Category("Integration"), NonParallelizable]
public sealed class OidcApiTests : IntegrationTestBase
{
    /// <summary>A sign-in the browser started: where it was sent, and the cookie that binds it to that browser.</summary>
    private sealed record StartedSignIn(string AuthorizationUrl, string State, string Cookie);

    private Task<HttpResponseMessage> BeginAsync(
        string purpose = "Login",
        string? bearer = null,
        string issuer = TestEnvironment.OidcIssuer,
        string redirectUri = TestEnvironment.OidcRedirectUri
    )
    {
        return Env.PostAsync(
            "/api/v1/auth/oidc/requests",
            new
            {
                issuer,
                redirectUri,
                purpose,
            },
            bearer
        );
    }

    private async Task<StartedSignIn> StartAsync(string purpose = "Login", string? bearer = null)
    {
        using var response = await BeginAsync(purpose, bearer);
        var redirect = await TestEnvironment.ReadAsync<OidcRedirectResponse>(response);
        var cookie = response.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
        var state = QueryHelpers.ParseQuery(new Uri(redirect.AuthorizationUrl).Query)["state"].ToString();
        return new(redirect.AuthorizationUrl, state, cookie);
    }

    private Task<HttpResponseMessage> CallbackAsync(StartedSignIn start, string code, string? cookie)
    {
        return Env.PostAsync("/api/v1/auth/oidc/callback", new { code, state = start.State }, cookie: cookie);
    }

    private async Task<HttpResponseMessage> CompleteAsync(
        StartedSignIn start,
        string? subject = null,
        string mode = "valid"
    )
    {
        var code = Env.Oidc.Code(start.AuthorizationUrl, subject, mode);
        return await CallbackAsync(start, code, start.Cookie);
    }

    private async Task<TokenPairResponse> SignedInAsync(StartedSignIn start, string? subject = null)
    {
        using var response = await CompleteAsync(start, subject);
        return await TestEnvironment.ReadAsync<TokenPairResponse>(response);
    }

    [Test]
    public async Task LoginCreatesAnExternalIdentityAndSingleUseBrowserBoundTransaction()
    {
        var start = await StartAsync();
        Assert.That(start.AuthorizationUrl, Does.Contain("code_challenge_method=S256").And.Contain("scope=openid"));
        var code = Env.Oidc.Code(start.AuthorizationUrl);
        // Another browser: the cookie has the right name and somebody else's secret.
        var foreignCookie = start.Cookie.Split('=')[0] + "=" + OpaqueSecret.Generate();
        using var foreign = await CallbackAsync(start, code, foreignCookie);
        await TestEnvironment.ExpectAsync(foreign, HttpStatusCode.Unauthorized);
        using var completed = await CallbackAsync(start, code, start.Cookie);
        var pair = await TestEnvironment.ReadAsync<TokenPairResponse>(completed);
        using var replayed = await CallbackAsync(start, code, start.Cookie);
        await TestEnvironment.ExpectAsync(replayed, HttpStatusCode.Unauthorized);
        await using var db = Env.OwnerDb();
        var identity = await db.Identities.SingleAsync(i => i.IdentityId == pair.IdentityId);
        Assert.That(identity.LoginEmail, Is.Null);
        Assert.That(await db.PasswordCredentials.AnyAsync(c => c.IdentityId == pair.IdentityId), Is.False);
        Assert.That(await db.ExternalIdentities.AnyAsync(e => e.IdentityId == pair.IdentityId), Is.True);
    }

    [Test]
    public async Task ExactIssuerSubjectReturnsTheSameIdentityWithoutCreatingALocalPassword()
    {
        var subject = Guid.NewGuid().ToString("D");
        var first = await SignedInAsync(await StartAsync(), subject);
        var second = await SignedInAsync(await StartAsync(), subject);
        Assert.That(second.IdentityId, Is.EqualTo(first.IdentityId));
        Assert.That(second.SessionId, Is.Not.EqualTo(first.SessionId));
    }

    [Test]
    public async Task ExplicitLinkBindsOnlyTheAuthenticatedIdentity()
    {
        var (_, pair) = await Env.UserAsync();
        var subject = Guid.NewGuid().ToString("D");
        var linked = await SignedInAsync(await StartAsync("Link", pair.AccessToken), subject);
        Assert.That(linked.IdentityId, Is.EqualTo(pair.IdentityId));
        Assert.That((await SignedInAsync(await StartAsync(), subject)).IdentityId, Is.EqualTo(pair.IdentityId));
    }

    [Test]
    public async Task LinkRechecksItsOriginalSessionAfterTheRemoteExchange()
    {
        var (_, pair) = await Env.UserAsync();
        var start = await StartAsync("Link", pair.AccessToken);
        using var revoked = await Env.RevokeAsync(pair, pair.SessionId, Guid.NewGuid());
        await TestEnvironment.ExpectAsync(revoked, HttpStatusCode.OK);
        using var completed = await CompleteAsync(start);
        await TestEnvironment.ExpectAsync(completed, HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task AnExternalBindingCannotBeTransferredToAnotherIdentity()
    {
        var subject = Guid.NewGuid().ToString("D");
        await SignedInAsync(await StartAsync(), subject);
        var (_, pair) = await Env.UserAsync();
        var start = await StartAsync("Link", pair.AccessToken);
        using var completed = await CompleteAsync(start, subject);
        await TestEnvironment.ExpectAsync(completed, HttpStatusCode.Conflict);
    }

    [TestCase("nonce", 401)]
    [TestCase("issuer", 401)]
    [TestCase("audience", 401)]
    [TestCase("expired", 401)]
    [TestCase("unavailable", 503)]
    public async Task InvalidProviderResponsesDoNotIssueVairasCredentials(string mode, int status)
    {
        var start = await StartAsync();
        using var completed = await CompleteAsync(start, mode: mode);
        await TestEnvironment.ExpectAsync(completed, (HttpStatusCode)status);
        await using var db = Env.OwnerDb();
        var stateDigest = OpaqueSecret.Digest(start.State);
        Assert.That((await db.OidcRequests.SingleAsync(r => r.StateDigest == stateDigest)).ConsumedAt, Is.Not.Null);
        Assert.That(await db.Sessions.AnyAsync(), Is.False);
    }

    [Test]
    public async Task ProviderRedirectPurposeAndAnonymousLinkAreRestricted()
    {
        using var anonymousLink = await BeginAsync("Link");
        await TestEnvironment.ExpectAsync(anonymousLink, HttpStatusCode.Unauthorized);
        using var unknownPurpose = await BeginAsync("Unexpected");
        await TestEnvironment.ExpectAsync(unknownPurpose, HttpStatusCode.BadRequest);
        using var unknownIssuer = await BeginAsync(issuer: "https://evil.test");
        await TestEnvironment.ExpectAsync(unknownIssuer, HttpStatusCode.BadRequest);
        using var unknownRedirect = await BeginAsync(redirectUri: "https://evil.test/oidc/callback");
        await TestEnvironment.ExpectAsync(unknownRedirect, HttpStatusCode.BadRequest);
    }

    [Test]
    public async Task ExpiredTransactionsCannotBeConsumed()
    {
        var start = await StartAsync();
        await using var db = Env.OwnerDb();
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE oidc_request SET created_at=clock_timestamp()-interval '2 hours', expires_at=clock_timestamp()-interval '1 hour' WHERE state_digest={OpaqueSecret.Digest(start.State)}"
        );
        using var completed = await CompleteAsync(start);
        await TestEnvironment.ExpectAsync(completed, HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task BrowserCallbackRequiresTheSecureCorrelationCookie()
    {
        using var response = await Env.Client.PostAsJsonAsync(
            "/api/v1/auth/oidc/requests",
            new
            {
                issuer = "https://issuer.test",
                redirectUri = "https://frontend.test/oidc/callback",
                purpose = "Login",
            }
        );
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
        var redirect = (await response.Content.ReadFromJsonAsync<OidcRedirectResponse>())!;
        var cookie = response.Headers.GetValues("Set-Cookie").Single();
        Assert.That(
            cookie.ToLowerInvariant(),
            Does.Contain("secure").And.Contain("httponly").And.Contain("samesite=lax").And.Contain("path=/")
        );
        var state = QueryHelpers.ParseQuery(new Uri(redirect.AuthorizationUrl).Query)["state"].ToString();
        var code = Env.Oidc.Code(redirect.AuthorizationUrl);
        using var missing = await Env.Client.PostAsJsonAsync("/api/v1/auth/oidc/callback", new { code, state });
        Assert.That(missing.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        using var callback = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/oidc/callback")
        {
            Content = JsonContent.Create(new { code, state }),
        };
        callback.Headers.Add("Cookie", cookie.Split(';')[0]);
        using var complete = await Env.Client.SendAsync(callback);
        Assert.That(complete.StatusCode, Is.EqualTo(HttpStatusCode.OK), await complete.Content.ReadAsStringAsync());
    }
}
