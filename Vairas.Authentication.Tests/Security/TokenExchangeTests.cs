namespace Vairas.Authentication.Tests.Security;

[TestFixture, Category("Unit")]
public sealed class TokenExchangeTests : TokenExchangeTestBase
{
    [Test]
    public async Task Two_hops_issue_distinct_single_audience_tokens_with_immutable_school_and_actor_chain()
    {
        var first = await First();
        var a = new JwtSecurityTokenHandler().ReadJwtToken(first.AccessToken);
        Assert.That(a.Audiences, Is.EqualTo(new[] { Options.Delegation.McpResource }));
        Assert.That(a.Subject, Is.EqualTo(Identity.ToString()));
        Assert.That(first.ExpiresIn, Is.InRange(1, 30));
        Assert.That(a.Claims.Single(c => c.Type == "school_id").Value, Is.EqualTo(School.ToString()));
        var second = await Issue(
            "mcp-server",
            Secret,
            first.AccessToken,
            TokenType,
            TokenType,
            Options.Delegation.Resources["school-management"],
            "mcp.get_my_enrollments",
            School.ToString()
        );
        var b = new JwtSecurityTokenHandler().ReadJwtToken(second.AccessToken);
        Assert.That(b.Audiences, Is.EqualTo(new[] { "vairas-school-management" }));
        Assert.That(second.AccessToken, Is.Not.EqualTo(first.AccessToken));
        Assert.That(
            b.Claims.Single(c => c.Type == "act").Value,
            Does.Contain("mcp-server").And.Contain("chat-backend")
        );
        Assert.That(b.ValidTo, Is.LessThanOrEqualTo(a.ValidTo));
    }

    [Test]
    public async Task School_resources_are_delegated_to_school_and_vehicle_owners_only()
    {
        var first = await First(scope: "mcp.context.read mcp.get_school_resources");
        foreach (var owner in new[] { "school-management", "vehicle-management" })
        {
            var token = await Issue(
                "mcp-server",
                Secret,
                first.AccessToken,
                TokenType,
                TokenType,
                Options.Delegation.Resources[owner],
                "mcp.get_school_resources",
                School.ToString()
            );
            var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token.AccessToken);
            Assert.That(jwt.Audiences, Is.EqualTo(new[] { "vairas-" + owner }));
            Assert.That(jwt.Claims.Single(c => c.Type == "scope").Value, Is.EqualTo("mcp.get_school_resources"));
        }
        Refused(() =>
            Issue(
                "mcp-server",
                Secret,
                first.AccessToken,
                TokenType,
                TokenType,
                Options.Delegation.Resources["scheduling"],
                "mcp.get_school_resources",
                School.ToString()
            )
        );
    }

    [TestCase("disabled")]
    [TestCase("secret")]
    [TestCase("client")]
    [TestCase("target")]
    [TestCase("scope")]
    [TestCase("type")]
    [TestCase("expired")]
    [TestCase("signature")]
    [TestCase("revoked")]
    public void Invalid_initial_exchange_is_rejected(string variant)
    {
        var client = "chat-backend";
        var secret = Secret;
        var target = Options.Delegation.McpResource;
        var scope = "mcp.get_my_enrollments";
        var type = TokenType;
        var user = User();
        switch (variant)
        {
            case "disabled":
                Options.Delegation.Enabled = false;
                break;
            case "secret":
                secret = "wrong";
                break;
            case "client":
                client = "other";
                break;
            case "target":
                target = "https://attacker.invalid/";
                break;
            case "scope":
                scope = "scheduling.mcp.write";
                break;
            case "type":
                type = "id_token";
                break;
            case "expired":
                user = Signer.Issue(
                    Identity,
                    Session,
                    DateTimeOffset.UtcNow.AddSeconds(-30),
                    DateTimeOffset.UtcNow.AddSeconds(-10)
                );
                break;
            case "signature":
                var parts = user.Split('.');
                parts[2] = new string('A', parts[2].Length);
                user = string.Join('.', parts);
                break;
            case "revoked":
                Authentication
                    .Setup(a =>
                        a.ValidateSessionAsync(It.IsAny<ValidateSessionCommand>(), It.IsAny<CancellationToken>())
                    )
                    .ReturnsAsync(
                        new SessionValidationDto(false, Identity, Session, DateTimeOffset.UtcNow.AddSeconds(30))
                    );
                break;
        }
        Refused(() => Issue(client, secret, user, type, null, target, scope, School.ToString()));
    }

    // Clients tell the refusals apart by the OAuth reason; a wrong secret is not an exchange error at all.
    [TestCase("disabled", TokenExchangeError.UnsupportedGrantType)]
    [TestCase("client", TokenExchangeError.InvalidGrant)]
    [TestCase("target", TokenExchangeError.InvalidTarget)]
    [TestCase("scope", TokenExchangeError.InvalidScope)]
    [TestCase("type", TokenExchangeError.InvalidGrant)]
    [TestCase("signature", TokenExchangeError.InvalidGrant)]
    [TestCase("school", TokenExchangeError.InvalidGrant)]
    public void A_refused_initial_exchange_names_its_OAuth_reason(string variant, TokenExchangeError expected)
    {
        var client = variant == "client" ? "other" : "chat-backend";
        var target = variant == "target" ? "https://attacker.invalid/" : Options.Delegation.McpResource;
        var scope = variant == "scope" ? "scheduling.mcp.write" : "mcp.get_my_enrollments";
        var type = variant == "type" ? "id_token" : TokenType;
        var user = variant == "signature" ? User()[..^8] + "AAAAAAAA" : User();
        var school = variant == "school" ? "not-a-school" : School.ToString();
        Options.Delegation.Enabled = variant != "disabled";

        var error = Assert.ThrowsAsync<TokenExchangeException>(() =>
            Issue(client, Secret, user, type, null, target, scope, school)
        );

        Assert.That(error!.Error, Is.EqualTo(expected));
    }

    [TestCase("wrong-secret")]
    [TestCase("unknown-client")]
    [TestCase("exchange-not-allowed")]
    public void A_client_that_cannot_prove_itself_is_unauthorized(string variant)
    {
        Options.WorkloadClients["other"].AllowTokenExchange = variant != "exchange-not-allowed";
        var client = variant switch
        {
            "unknown-client" => "nobody",
            "exchange-not-allowed" => "other",
            _ => "chat-backend",
        };
        var secret = variant == "wrong-secret" ? "wrong" : Secret;

        Assert.ThrowsAsync<UnauthorizedException>(() =>
            Issue(
                client,
                secret,
                User(),
                TokenType,
                null,
                Options.Delegation.McpResource,
                "mcp.get_my_enrollments",
                School.ToString()
            )
        );
    }

    [Test]
    public async Task A_subject_token_from_a_slightly_ahead_clock_is_accepted_but_not_one_far_ahead()
    {
        // R.32: right after a start the issuer's clock can be a few seconds ahead of this one; expiry stays strict.
        var near = Signer.Issue(
            Identity,
            Session,
            DateTimeOffset.UtcNow.AddSeconds(10),
            DateTimeOffset.UtcNow.AddMinutes(10)
        );
        Assert.That((await First(near)).AccessToken, Is.Not.Empty);
        var far = Signer.Issue(
            Identity,
            Session,
            DateTimeOffset.UtcNow.AddMinutes(2),
            DateTimeOffset.UtcNow.AddMinutes(10)
        );
        Refused(() => First(far));
    }

    [TestCase("school")]
    [TestCase("scope")]
    [TestCase("owner")]
    [TestCase("third-hop")]
    public async Task Second_hop_cannot_change_school_escalate_scope_or_extend_the_chain(string variant)
    {
        var first = await First();
        var subject = first.AccessToken;
        var tenant = School;
        var scope = "mcp.get_my_enrollments";
        var target = Options.Delegation.Resources["school-management"];
        switch (variant)
        {
            case "school":
                tenant = Guid.NewGuid();
                break;
            case "scope":
                scope = "mcp.get_my_lessons";
                break;
            case "owner":
                target = Options.Delegation.Resources["scheduling"];
                break;
            case "third-hop":
                subject = (
                    await Issue("mcp-server", Secret, subject, TokenType, null, target, scope, School.ToString())
                ).AccessToken;
                break;
        }
        Refused(() => Issue("mcp-server", Secret, subject, TokenType, null, target, scope, tenant.ToString()));
    }
}
