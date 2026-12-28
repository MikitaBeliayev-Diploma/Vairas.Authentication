namespace Vairas.Authentication.Tests.Configuration;

/// <summary>Everyone reaches the public endpoints through the gateway, yet each client has a budget of its own.</summary>
[TestFixture, Category("Unit")]
public sealed class ClientAddressTests
{
    private const string Gateway = "127.0.0.1";

    [Test]
    public async Task Clients_behind_the_gateway_do_not_share_one_budget()
    {
        await using var app = await StartAsync(Gateway);
        using var client = app.GetTestClient();

        Assert.That(await SendAsync(client, "203.0.113.1"), Is.EqualTo(HttpStatusCode.OK));
        Assert.That(await SendAsync(client, "203.0.113.1"), Is.EqualTo(HttpStatusCode.TooManyRequests));
        Assert.That(await SendAsync(client, "203.0.113.2"), Is.EqualTo(HttpStatusCode.OK));
    }

    [Test]
    public async Task A_caller_that_is_not_a_listed_proxy_cannot_choose_its_address()
    {
        await using var app = await StartAsync("198.51.100.7");
        using var client = app.GetTestClient();

        Assert.That(await SendAsync(client, "203.0.113.1"), Is.EqualTo(HttpStatusCode.OK));
        Assert.That(await SendAsync(client, "203.0.113.2"), Is.EqualTo(HttpStatusCode.TooManyRequests));
    }

    private static async Task<WebApplication> StartAsync(string connectionAddress)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.Configure<RateLimitOptions>(options =>
        {
            options.RequestsPerMinute = 1;
            options.TrustedProxies = [Gateway];
        });
        builder.Services.AddTrustedProxies().AddPerAddressRateLimiting();
        var app = builder.Build();
        app.Use(
            (http, next) =>
            {
                http.Connection.RemoteIpAddress = IPAddress.Parse(connectionAddress);
                return next(http);
            }
        );
        app.UseForwardedHeaders();
        app.UseRouting();
        app.UseRateLimiter();
        app.MapGet("/", () => Results.Ok()).RequireRateLimiting(RateLimitPolicies.Public);
        await app.StartAsync();
        return app;
    }

    private static async Task<HttpStatusCode> SendAsync(HttpClient client, string forwardedFor)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/");
        request.Headers.Add("X-Forwarded-For", forwardedFor);
        using var response = await client.SendAsync(request);
        return response.StatusCode;
    }
}
