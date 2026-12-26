namespace Vairas.Authentication.Tests.Infrastructure;

/// <summary>
/// An integration test calls the API over HTTP against the shared PostgreSQL database.
/// Every test starts from empty tables.
/// </summary>
public abstract class IntegrationTestBase
{
    protected TestEnvironment Env { get; private set; } = null!;

    [OneTimeSetUp]
    public async Task Start()
    {
        Env = await SharedTestEnvironment.GetAsync();
    }

    [SetUp]
    public Task Reset()
    {
        return Env.ResetAsync();
    }
}
