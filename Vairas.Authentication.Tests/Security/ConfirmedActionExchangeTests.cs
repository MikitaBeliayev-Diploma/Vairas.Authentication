namespace Vairas.Authentication.Tests.Security;

/// <summary>Exchanges that carry a confirmed lesson action from the assistant to Scheduling.</summary>
[TestFixture, Category("Unit")]
public sealed class ConfirmedActionExchangeTests : TokenExchangeTestBase
{
    private LessonActionBinding Binding(string kind = "Booking")
    {
        return new(
            School,
            Guid.NewGuid(),
            Guid.NewGuid(),
            Guid.NewGuid(),
            Identity,
            Guid.NewGuid(),
            Session,
            kind,
            new('a', 64),
            new('b', 64)
        );
    }

    [TestCase("Booking")]
    [TestCase("Rescheduling")]
    public async Task Confirmed_action_exchange_preserves_exact_binding_across_only_two_hops(string kind)
    {
        Options.Delegation.ConfirmedLessonActionsEnabled = true;
        var binding = Binding(kind);
        var json = JsonSerializer.Serialize(binding, LessonActions.Json);
        var first = await Issue(
            "chat-backend",
            Secret,
            User(),
            TokenType,
            null,
            Options.Delegation.McpResource,
            LessonActions.Scope(kind),
            School.ToString(),
            json
        );
        var second = await Issue(
            "mcp-server",
            Secret,
            first.AccessToken,
            TokenType,
            null,
            Options.Delegation.Resources["scheduling"],
            LessonActions.Scope(kind),
            School.ToString()
        );
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(second.AccessToken);
        Assert.That(jwt.Audiences, Is.EqualTo(new[] { "vairas-scheduling" }));
        Assert.That(jwt.Claims.Single(c => c.Type == LessonActions.Claim).Value, Is.EqualTo(json));
        Assert.That(jwt.Claims.Single(c => c.Type == "vairas_delegation").Value, Is.EqualTo(LessonActions.Profile));
        Assert.That(second.ExpiresIn, Is.InRange(1, 30));
        Refused(() =>
            Issue(
                "mcp-server",
                Secret,
                second.AccessToken,
                TokenType,
                null,
                Options.Delegation.Resources["scheduling"],
                LessonActions.Scope(kind),
                School.ToString()
            )
        );
    }

    [TestCase("disabled")]
    [TestCase("identity")]
    [TestCase("session")]
    [TestCase("school")]
    [TestCase("kind")]
    [TestCase("digest")]
    [TestCase("scope")]
    public void Invalid_execution_binding_cannot_be_minted(string variant)
    {
        Options.Delegation.ConfirmedLessonActionsEnabled = true;
        var binding = Binding();
        var scope = LessonActions.Scope(binding.Kind);
        switch (variant)
        {
            case "disabled":
                Options.Delegation.ConfirmedLessonActionsEnabled = false;
                break;
            case "identity":
                binding = binding with { IdentityId = Guid.NewGuid() };
                break;
            case "session":
                binding = binding with { SessionId = Guid.NewGuid() };
                break;
            case "school":
                binding = binding with { SchoolId = Guid.NewGuid() };
                break;
            case "kind":
                binding = binding with { Kind = "Cancel" };
                break;
            case "digest":
                binding = binding with { CommandDigest = "bad" };
                break;
            case "scope":
                scope = "mcp.create_lesson_booking mcp.get_my_lessons";
                break;
        }
        Refused(() =>
            Issue(
                "chat-backend",
                Secret,
                User(),
                TokenType,
                null,
                Options.Delegation.McpResource,
                scope,
                School.ToString(),
                JsonSerializer.Serialize(binding, LessonActions.Json)
            )
        );
    }

    [Test]
    public async Task Read_preview_token_cannot_be_upgraded_or_execution_token_sent_to_another_owner()
    {
        Options.Delegation.ConfirmedLessonActionsEnabled = true;
        var preview = await First();
        Refused(() =>
            Issue(
                "mcp-server",
                Secret,
                preview.AccessToken,
                TokenType,
                null,
                Options.Delegation.Resources["scheduling"],
                "mcp.create_lesson_booking",
                School.ToString()
            )
        );
        var first = await Issue(
            "chat-backend",
            Secret,
            User(),
            TokenType,
            null,
            Options.Delegation.McpResource,
            "mcp.create_lesson_booking",
            School.ToString(),
            JsonSerializer.Serialize(Binding(), LessonActions.Json)
        );
        Refused(() =>
            Issue(
                "mcp-server",
                Secret,
                first.AccessToken,
                TokenType,
                null,
                Options.Delegation.Resources["school-management"],
                "mcp.create_lesson_booking",
                School.ToString()
            )
        );
        Refused(() =>
            Issue(
                "mcp-server",
                Secret,
                first.AccessToken,
                TokenType,
                null,
                Options.Delegation.Resources["scheduling"],
                "mcp.reschedule_lesson_booking",
                School.ToString()
            )
        );
    }
}
