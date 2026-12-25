namespace Vairas.Authentication.Tests.Api;

[TestFixture, Category("Integration"), NonParallelizable]
public sealed class AuthenticationApiTests : IntegrationTestBase
{
    [Test]
    public async Task RegistrationIsGenericAndCannotReplaceAnExistingCredential()
    {
        var email = TestEnvironment.NewEmail();
        using var first = await Env.RegisterAsync(email.ToUpperInvariant());
        using var second = await Env.RegisterAsync(email, "Attacker passphrase 2026");
        await TestEnvironment.ExpectAsync(first, HttpStatusCode.Accepted);
        Assert.That(second.StatusCode, Is.EqualTo(first.StatusCode));
        Assert.That(await second.Content.ReadAsStringAsync(), Is.EqualTo(await first.Content.ReadAsStringAsync()));
        await using var db = Env.OwnerDb();
        var identity = await db.Identities.SingleAsync(i => i.LoginEmail == email);
        var credential = await db.PasswordCredentials.SingleAsync(c => c.IdentityId == identity.IdentityId);
        using var hasher = new PasswordHasher();
        Assert.That(hasher.Verify(credential.PasswordHash, TestEnvironment.Password), Is.True);
        Assert.That(credential.PasswordHash, Does.StartWith("$argon2id$"));
        var mail = await Env.MailAsync(email);
        var challenge = await db.Challenges.SingleAsync(c => c.IdentityId == identity.IdentityId);
        var delivery = await db.Deliveries.SingleAsync(d => d.ChallengeId == challenge.ChallengeId);
        Assert.That(challenge.SecretDigest, Is.EqualTo(OpaqueSecret.Digest(mail.Token)));
        Assert.That(delivery.ProtectedPayload, Does.Not.Contain(mail.Token));
        // The address is not verified yet.
        using var login = await Env.LoginAsync(email);
        await TestEnvironment.ExpectAsync(login, HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task VerifiedLoginIssuesIdentityBoundJwtAndDigestOnlyRefresh()
    {
        var (_, pair) = await Env.UserAsync();
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(pair.AccessToken);
        Assert.Multiple(() =>
        {
            Assert.That(jwt.Header.Alg, Is.EqualTo("RS256"));
            Assert.That(jwt.Subject, Is.EqualTo(pair.IdentityId.ToString("D")));
            Assert.That(jwt.Claims.Single(c => c.Type == "sid").Value, Is.EqualTo(pair.SessionId.ToString("D")));
            Assert.That(jwt.Audiences, Does.Contain("vairas-user-management").And.Contain("vairas-authentication"));
            Assert.That(pair.ExpiresIn, Is.EqualTo(900));
        });
        await using var db = Env.OwnerDb();
        var token = await db.RefreshTokens.SingleAsync(t => t.SessionId == pair.SessionId);
        var session = await db.Sessions.SingleAsync(s => s.SessionId == pair.SessionId);
        Assert.That(token.SecretDigest, Is.EqualTo(OpaqueSecret.Digest(pair.RefreshToken)));
        Assert.That(token.ExpiresAt - token.CreatedAt, Is.EqualTo(TimeSpan.FromDays(7)));
        Assert.That(session.ExpiresAt - session.CreatedAt, Is.EqualTo(TimeSpan.FromDays(30)));
    }

    [Test]
    public async Task RefreshReuseCommitsWholeFamilyRevocationBeforeReturningDenial()
    {
        var (_, original) = await Env.UserAsync();
        var next = await RefreshedAsync(original.RefreshToken);
        Assert.That(next.SessionId, Is.EqualTo(original.SessionId));
        Assert.That(next.RefreshToken, Is.Not.EqualTo(original.RefreshToken));
        using var reused = await Env.RefreshAsync(original.RefreshToken);
        await TestEnvironment.ExpectAsync(reused, HttpStatusCode.Unauthorized);
        await using var db = Env.OwnerDb();
        var session = await db.Sessions.SingleAsync(s => s.SessionId == original.SessionId);
        Assert.That(session.RevocationReason, Is.EqualTo(RevocationReason.RefreshReuse));
        Assert.That(
            await db.RefreshTokens.Where(t => t.SessionId == original.SessionId).AllAsync(t => t.RevokedAt != null),
            Is.True
        );
        Assert.That(
            await db.SecurityEvents.AnyAsync(e => e.SessionId == original.SessionId && e.EventType == "RefreshReuse"),
            Is.True
        );
        using var successor = await Env.RefreshAsync(next.RefreshToken);
        await TestEnvironment.ExpectAsync(successor, HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task RotationAndReuseRevocationHoldTemporalConstraintsWhenLoginClockRanAhead()
    {
        // Deterministic regression for app/DB clock skew: the login instance's clock was two minutes ahead.
        var (_, original) = await Env.UserAsync();
        await TestDatabase.ExecuteAsync(
            Env.Database.OwnerConnection,
            $"UPDATE auth_session SET created_at=created_at+interval '2 minutes' WHERE session_id='{original.SessionId}';"
                + $"UPDATE refresh_token SET created_at=created_at+interval '2 minutes' WHERE session_id='{original.SessionId}';"
        );
        var next = await RefreshedAsync(original.RefreshToken);
        using var reused = await Env.RefreshAsync(original.RefreshToken);
        await TestEnvironment.ExpectAsync(reused, HttpStatusCode.Unauthorized);
        await using var db = Env.OwnerDb();
        var tokens = await db.RefreshTokens.Where(t => t.SessionId == original.SessionId).ToListAsync();
        var session = await db.Sessions.SingleAsync(s => s.SessionId == next.SessionId);
        Assert.Multiple(() =>
        {
            Assert.That(tokens, Has.Count.EqualTo(2));
            Assert.That(tokens.All(t => t.ConsumedAt is null || t.ConsumedAt >= t.CreatedAt), Is.True);
            Assert.That(tokens.All(t => t.RevokedAt >= t.CreatedAt), Is.True);
            Assert.That(session.RevocationReason, Is.EqualTo(RevocationReason.RefreshReuse));
        });
    }

    [Test]
    public async Task ConcurrentRefreshCannotCreateTwoLiveSuccessors()
    {
        var (_, original) = await Env.UserAsync();
        async Task<bool> Attempt()
        {
            using var response = await Env.RefreshAsync(original.RefreshToken);
            if (response.StatusCode == HttpStatusCode.OK)
            {
                return true;
            }

            await TestEnvironment.ExpectAsync(response, HttpStatusCode.Unauthorized);
            return false;
        }
        var results = await Task.WhenAll(Attempt(), Attempt());
        Assert.That(results.Count(x => x), Is.EqualTo(1));
        var admission = await Env.ValidateAsync(original.IdentityId, original.SessionId);
        Assert.That(admission.Active, Is.False);
        await using var db = Env.OwnerDb();
        Assert.That(await db.RefreshTokens.CountAsync(t => t.SessionId == original.SessionId), Is.EqualTo(2));
    }

    [Test]
    public async Task PasswordResetRevokesAllSessionsAndRejectsOldPasswordAndChallenge()
    {
        var (email, first) = await Env.UserAsync();
        var second = await Env.SignInAsync(email);
        using var requested = await Env.RequestChallengeAsync(email, "ResetPassword");
        await TestEnvironment.ExpectAsync(requested, HttpStatusCode.Accepted);
        var mail = await Env.MailAsync(email, ChallengePurpose.ResetPassword);
        using var withoutPassword = await Env.CompleteChallengeAsync(mail.Token);
        await TestEnvironment.ExpectAsync(withoutPassword, HttpStatusCode.BadRequest);
        using var reset = await Env.CompleteChallengeAsync(mail.Token, "Replacement passphrase 2026");
        await TestEnvironment.ExpectAsync(reset, HttpStatusCode.OK);
        foreach (var pair in new[] { first, second })
        {
            Assert.That((await Env.ValidateAsync(pair.IdentityId, pair.SessionId)).Active, Is.False);
            using var refresh = await Env.RefreshAsync(pair.RefreshToken);
            await TestEnvironment.ExpectAsync(refresh, HttpStatusCode.Unauthorized);
        }

        using var again = await Env.CompleteChallengeAsync(mail.Token, "Different passphrase 2026");
        await TestEnvironment.ExpectAsync(again, HttpStatusCode.Unauthorized);
        using var oldPassword = await Env.LoginAsync(email);
        await TestEnvironment.ExpectAsync(oldPassword, HttpStatusCode.Unauthorized);
        Assert.That(
            (await Env.SignInAsync(email, "Replacement passphrase 2026")).IdentityId,
            Is.EqualTo(first.IdentityId)
        );
    }

    [Test]
    public async Task NewChallengeInvalidatesItsPredecessorAndDoesNotDiscloseUnknownAccounts()
    {
        var (email, pair) = await Env.UserAsync();
        using var accepted = await Env.RequestChallengeAsync(email, "ResetPassword");
        await TestEnvironment.ExpectAsync(accepted, HttpStatusCode.Accepted);
        var old = await Env.MailAsync(email, ChallengePurpose.ResetPassword);
        using var repeated = await Env.RequestChallengeAsync(email, "ResetPassword");
        await TestEnvironment.ExpectAsync(repeated, HttpStatusCode.Accepted);
        var current = await Env.MailAsync(email, ChallengePurpose.ResetPassword);
        Assert.That(current.Token, Is.Not.EqualTo(old.Token));
        using var stale = await Env.CompleteChallengeAsync(old.Token, TestEnvironment.Password);
        await TestEnvironment.ExpectAsync(stale, HttpStatusCode.Unauthorized);
        using var unknown = await Env.RequestChallengeAsync(TestEnvironment.NewEmail(), "ResetPassword");
        Assert.That(unknown.StatusCode, Is.EqualTo(accepted.StatusCode));
        Assert.That(await unknown.Content.ReadAsStringAsync(), Is.EqualTo(await accepted.Content.ReadAsStringAsync()));
        await using var db = Env.OwnerDb();
        Assert.That(
            await db.Deliveries.AnyAsync(d => d.Status == DeliveryStatus.Superseded && d.ProtectedPayload == null),
            Is.True
        );
        Assert.That((await Env.ValidateAsync(pair.IdentityId, pair.SessionId)).Active, Is.True);
    }

    [TestCase("Expired")]
    [TestCase("Revision")]
    [TestCase("Disabled")]
    public async Task StaleOrDisabledChallengesCannotChangeCredentials(string reason)
    {
        var (email, pair) = await Env.UserAsync();
        using var requested = await Env.RequestChallengeAsync(email, "ResetPassword");
        await TestEnvironment.ExpectAsync(requested, HttpStatusCode.Accepted);
        var mail = await Env.MailAsync(email, ChallengePurpose.ResetPassword);
        await using var db = Env.OwnerDb();
        if (reason == "Expired")
        {
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"UPDATE account_challenge SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 hour' WHERE identity_id={pair.IdentityId} AND purpose='ResetPassword'"
            );
        }

        if (reason == "Revision")
        {
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"UPDATE identity SET credential_revision=credential_revision+1 WHERE identity_id={pair.IdentityId}"
            );
        }

        if (reason == "Disabled")
        {
            await db.Database.ExecuteSqlInterpolatedAsync(
                $"UPDATE identity SET security_state='Disabled' WHERE identity_id={pair.IdentityId}"
            );
        }

        using var completion = await Env.CompleteChallengeAsync(mail.Token, "Replacement passphrase 2026");
        await TestEnvironment.ExpectAsync(completion, HttpStatusCode.Unauthorized);
    }

    [Test]
    public async Task RevocationRetriesReturnTheSameResultAndCannotChangeTargetOrIdentity()
    {
        var (_, pair) = await Env.UserAsync();
        var operation = Guid.NewGuid();
        using var first = await Env.RevokeAsync(pair, pair.SessionId, operation);
        await TestEnvironment.ExpectAsync(first, HttpStatusCode.OK);
        using var retry = await Env.RevokeAsync(pair, pair.SessionId, operation);
        Assert.That(retry.StatusCode, Is.EqualTo(first.StatusCode));
        Assert.That(await retry.Content.ReadAsStringAsync(), Is.EqualTo(await first.Content.ReadAsStringAsync()));
        using var retargeted = await Env.RevokeAsync(pair, Guid.NewGuid(), operation);
        await TestEnvironment.ExpectAsync(retargeted, HttpStatusCode.Conflict);
        // A revoked session gets the saved answer of its own logout and nothing else.
        using var another = await Env.RevokeAsync(pair, pair.SessionId, Guid.NewGuid());
        await TestEnvironment.ExpectAsync(another, HttpStatusCode.Unauthorized);
        await using var db = Env.OwnerDb();
        Assert.That(await db.Operations.CountAsync(o => o.OperationId == operation), Is.EqualTo(1));
    }

    [Test]
    public async Task CannotRevokeAnotherIdentitySessionOrValidateItsBinding()
    {
        var (_, first) = await Env.UserAsync();
        var (_, second) = await Env.UserAsync();
        var result = await Env.ValidateAsync(first.IdentityId, second.SessionId);
        Assert.That(
            result,
            Is.EqualTo(new SessionValidationResponse(false, first.IdentityId, second.SessionId, result.ValidUntil))
        );
        Assert.That(result.ValidUntil, Is.GreaterThan(DateTimeOffset.UtcNow));
        using var foreign = await Env.RevokeAsync(first, second.SessionId, Guid.NewGuid());
        await TestEnvironment.ExpectAsync(foreign, HttpStatusCode.NotFound);
    }

    [Test]
    public async Task RejectedRevocationRetainsItsBindingAndCannotBeRetargeted()
    {
        var (_, pair) = await Env.UserAsync();
        var absent = Guid.NewGuid();
        var operation = Guid.NewGuid();
        using var rejected = await Env.RevokeAsync(pair, absent, operation);
        await TestEnvironment.ExpectAsync(rejected, HttpStatusCode.NotFound);
        using var repeated = await Env.RevokeAsync(pair, absent, operation);
        await TestEnvironment.ExpectAsync(repeated, HttpStatusCode.NotFound);
        using var retargeted = await Env.RevokeAsync(pair, pair.SessionId, operation);
        await TestEnvironment.ExpectAsync(retargeted, HttpStatusCode.Conflict);
        Assert.That((await Env.ValidateAsync(pair.IdentityId, pair.SessionId)).Active, Is.True);
    }

    [Test]
    public async Task HttpApiExercisesRegistrationVerificationLoginAndLogout()
    {
        var email = TestEnvironment.NewEmail();
        using var registration = await Env.Client.PostAsJsonAsync(
            "/api/v1/auth/registrations",
            new { email, password = TestEnvironment.Password }
        );
        Assert.That(
            registration.StatusCode,
            Is.EqualTo(HttpStatusCode.Accepted),
            await registration.Content.ReadAsStringAsync()
        );
        Assert.That(registration.Headers.CacheControl?.NoStore, Is.True);
        var mail = await Env.MailAsync(email);
        using var completion = await Env.Client.PostAsJsonAsync(
            "/api/v1/auth/challenges/completion",
            new { challengeToken = mail.Token }
        );
        Assert.That(completion.StatusCode, Is.EqualTo(HttpStatusCode.OK), await completion.Content.ReadAsStringAsync());
        using var login = await Env.Client.PostAsJsonAsync(
            "/api/v1/auth/login",
            new { email, password = TestEnvironment.Password }
        );
        Assert.That(login.StatusCode, Is.EqualTo(HttpStatusCode.OK), await login.Content.ReadAsStringAsync());
        var pair = (await login.Content.ReadFromJsonAsync<TokenPairResponse>())!;
        using var revoke = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/v1/auth/sessions/{pair.SessionId}/revocation"
        );
        revoke.Headers.Authorization = new("Bearer", pair.AccessToken);
        revoke.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString());
        using var response = await Env.Client.SendAsync(revoke);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
    }

    [TestCase("{\"email\":\"x@example.test\",\"password\":\"x\",\"role\":\"Admin\"}")]
    [TestCase("{\"email\":\"x@example.test\",\"email\":\"y@example.test\",\"password\":\"valid passphrase 2026\"}")]
    [TestCase("{\"Email\":\"x@example.test\",\"password\":\"valid passphrase 2026\"}")]
    public async Task InvalidJsonShapesAreRejectedWithoutReflectingSecrets(string payload)
    {
        using var response = await Env.Client.PostAsync(
            "/api/v1/auth/registrations",
            new StringContent(payload, Encoding.UTF8, "application/json")
        );
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        var body = await response.Content.ReadAsStringAsync();
        Assert.That(body, Does.Not.Contain("passphrase").And.Not.Contain("x@example.test"));
        Assert.That(response.Content.Headers.ContentType!.MediaType, Is.EqualTo("application/problem+json"));
    }

    // The purpose is a closed list of exact names; anything else is a malformed request.
    [TestCase("Other")]
    [TestCase("resetpassword")]
    [TestCase("1")]
    public async Task UnknownChallengePurposeIsRejectedAsAMalformedRequest(string purpose)
    {
        using var response = await Env.RequestChallengeAsync(TestEnvironment.NewEmail(), purpose);
        await TestEnvironment.ExpectAsync(response, HttpStatusCode.BadRequest);
        using var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.That(problem.RootElement.GetProperty("code").GetString(), Is.EqualTo("VALIDATION_FAILED"));
    }

    [Test]
    public async Task WorkloadScopesAndAudiencesAreEnforced()
    {
        var (_, pair) = await Env.UserAsync();
        var token = await Env.WorkloadTokenAsync(
            scope: "identity.validate school.profile-provisioning confirmations.validate"
        );
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token);
        Assert.That(jwt.Subject, Is.EqualTo("user-management"));
        Assert.That(
            jwt.Audiences,
            Does.Contain("vairas-authentication-internal").And.Not.Contain("vairas-user-management")
        );
        using var request = new HttpRequestMessage(HttpMethod.Post, "/internal/v1/sessions/validate")
        {
            Content = JsonContent.Create(new SessionValidationRequest(pair.IdentityId, pair.SessionId)),
        };
        request.Headers.Authorization = new("Bearer", token);
        using var response = await Env.Client.SendAsync(request);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
        Assert.That((await response.Content.ReadFromJsonAsync<SessionValidationResponse>())!.Active, Is.True);
        using var denied = await Env.TokenAsync("reader", "identity.validate");
        Assert.That(denied.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        using var wrongAudience = new HttpRequestMessage(HttpMethod.Post, "/internal/v1/sessions/validate")
        {
            Content = JsonContent.Create(new SessionValidationRequest(pair.IdentityId, pair.SessionId)),
        };
        wrongAudience.Headers.Authorization = new("Bearer", pair.AccessToken);
        using var wrong = await Env.Client.SendAsync(wrongAudience);
        Assert.That(wrong.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    // A refused token exchange is answered in the OAuth format, with the reason in the `error` field. The test
    // host leaves delegation switched off, which is the first reason the exchange checks.
    [Test]
    public async Task RefusedTokenExchangeNamesItsOAuthReason()
    {
        using var response = await Env.TokenAsync(
            "user-management",
            "mcp.context.read",
            "urn:ietf:params:oauth:grant-type:token-exchange"
        );
        await TestEnvironment.ExpectAsync(response, HttpStatusCode.BadRequest);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Multiple(() =>
        {
            Assert.That(body.RootElement.GetProperty("error").GetString(), Is.EqualTo("unsupported_grant_type"));
            Assert.That(body.RootElement.GetProperty("code").GetString(), Is.EqualTo("UNSUPPORTED_GRANT_TYPE"));
            Assert.That(
                body.RootElement.GetProperty("error_description").GetString(),
                Is.EqualTo("The requested token exchange is not permitted.")
            );
            Assert.That(body.RootElement.GetProperty("correlationId").GetString(), Is.Not.Empty);
            Assert.That(response.Headers.CacheControl?.NoStore, Is.True);
        });
    }

    [Test]
    public async Task UntrustedBrowserOriginAndMalformedBearerAreDenied()
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/login")
        {
            Content = JsonContent.Create(new { email = "unknown@example.test", password = TestEnvironment.Password }),
        };
        request.Headers.Add("Origin", "https://evil.test");
        using var response = await Env.Client.SendAsync(request);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
        using var malformed = new HttpRequestMessage(
            HttpMethod.Post,
            $"/api/v1/auth/sessions/{Guid.NewGuid()}/revocation"
        );
        malformed.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "invalid");
        using var denied = await Env.Client.SendAsync(malformed);
        Assert.That(denied.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task ALocalhostHostHeaderCannotBypassTheTlsBoundary()
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "http://localhost:7100/api/v1/auth/login")
        {
            Content = JsonContent.Create(new { email = "unknown@example.test", password = TestEnvironment.Password }),
        };
        // TestServer has no loopback remote address. The untrusted Host header must not establish one.
        request.Headers.Host = "localhost";
        using var response = await Env.Client.SendAsync(request);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
        Assert.That(await response.Content.ReadAsStringAsync(), Does.Contain("TLS_REQUIRED"));
    }

    private async Task<TokenPairResponse> RefreshedAsync(string refreshToken)
    {
        using var response = await Env.RefreshAsync(refreshToken);
        return await TestEnvironment.ReadAsync<TokenPairResponse>(response);
    }
}
