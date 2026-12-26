extern alias UserManagement;
// Compiled only when the sibling User Management source is present; see UserManagementFactory.
using Vairas.UserManagement.Persistence.DataAccess;

namespace Vairas.Authentication.Tests.Api;

[TestFixture, Category("Integration"), NonParallelizable]
public sealed class InteroperabilityTests : IntegrationTestBase
{
    [Test]
    public async Task RealUserManagementAcceptsNewIssuerAndRejectsSessionAfterLogout()
    {
        var connections = await Env.Database.CreateSiblingDatabaseAsync();
        await Env.Database.PrepareSiblingDatabaseAsync(connections.Owner);
        var options = new DbContextOptionsBuilder<VairasDbContext>();
        options.UseNpgsql(connections.Owner);
        await using (var db = new VairasDbContext(options.Options))
        {
            await db.Database.MigrateAsync();
        }

        await Env.Database.GrantSiblingRuntimeAsync(connections.Owner);
        await using var factory = new UserManagementFactory(connections.Runtime, Env.Client, Env.WorkloadSecret);
        using var client = factory.CreateClient(new() { BaseAddress = new Uri("https://localhost:5151") });
        var (_, pair) = await Env.UserAsync();
        client.DefaultRequestHeaders.Authorization = new("Bearer", pair.AccessToken);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/users/me")
        {
            Content = JsonContent.Create(
                new
                {
                    firstName = "Synthetic",
                    lastName = "Learner",
                    emailAddress = (string?)null,
                    phoneNumber = (string?)null,
                }
            ),
        };
        request.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString("D"));
        using var created = await client.SendAsync(request);
        Assert.That(created.StatusCode, Is.EqualTo(HttpStatusCode.Created), await created.Content.ReadAsStringAsync());
        using var read = await client.GetAsync("/api/v1/users/me");
        Assert.That(read.StatusCode, Is.EqualTo(HttpStatusCode.OK), await read.Content.ReadAsStringAsync());
        using var revoked = await Env.RevokeAsync(pair, pair.SessionId, Guid.NewGuid());
        await TestEnvironment.ExpectAsync(revoked, HttpStatusCode.OK);
        using var after = await client.GetAsync("/api/v1/users/me");
        Assert.That(after.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized), await after.Content.ReadAsStringAsync());
    }
}
