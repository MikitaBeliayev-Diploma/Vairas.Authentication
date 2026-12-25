namespace Vairas.Authentication.Tests.Workers;

/// <summary>
/// The mail queue against the real database. The worker has no HTTP endpoint, so these tests take its steps from
/// the running host, exactly as the worker itself does.
/// </summary>
[TestFixture, Category("Integration"), NonParallelizable]
public sealed class ChallengeDeliveryTests : IntegrationTestBase
{
    private async Task RegisterAsync()
    {
        using var registration = await Env.RegisterAsync(TestEnvironment.NewEmail());
        await TestEnvironment.ExpectAsync(registration, HttpStatusCode.Accepted);
    }

    [Test]
    public async Task ExpiredLeaseBecomesUnknownAndCannotBeAcknowledgedByTheOldWorker()
    {
        await RegisterAsync();
        using var scope = Env.Factory.Services.CreateScope();
        var deliveries = scope.ServiceProvider.GetRequiredService<IChallengeDeliveryService>();
        var item = (await deliveries.ClaimAsync(default))!;
        await using var db = Env.OwnerDb();
        var claimed = await db.Deliveries.AsNoTracking().SingleAsync(d => d.DeliveryId == item.DeliveryId);
        Assert.That(claimed.Status, Is.EqualTo(DeliveryStatus.Sending));
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE challenge_delivery SET leased_until=clock_timestamp()-interval '1 second' WHERE delivery_id={item.DeliveryId}"
        );
        Assert.That(await deliveries.ClaimAsync(default), Is.Null);
        await deliveries.CompleteAsync(item.DeliveryId, item.LeaseId, new(DeliveryOutcome.Sent), default);
        var saved = await db.Deliveries.AsNoTracking().SingleAsync(d => d.DeliveryId == item.DeliveryId);
        Assert.That(saved.Status, Is.EqualTo(DeliveryStatus.Unknown));
        Assert.That(saved.ProtectedPayload, Is.Null);
    }

    [Test]
    public async Task KnownFailuresBackOffAndSuccessfulAcknowledgmentErasesThePayload()
    {
        await RegisterAsync();
        using var scope = Env.Factory.Services.CreateScope();
        var deliveries = scope.ServiceProvider.GetRequiredService<IChallengeDeliveryService>();
        var first = (await deliveries.ClaimAsync(default))!;
        await deliveries.CompleteAsync(
            first.DeliveryId,
            first.LeaseId,
            new(DeliveryOutcome.Retry, "SMTP_UNAVAILABLE"),
            default
        );
        Assert.That(await deliveries.ClaimAsync(default), Is.Null);
        await using var db = Env.OwnerDb();
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE challenge_delivery SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE delivery_id={first.DeliveryId}"
        );
        var retry = (await deliveries.ClaimAsync(default))!;
        Assert.That(retry.Attempts, Is.EqualTo(2));
        await deliveries.CompleteAsync(retry.DeliveryId, retry.LeaseId, new(DeliveryOutcome.Sent), default);
        var saved = await db.Deliveries.AsNoTracking().SingleAsync(d => d.DeliveryId == first.DeliveryId);
        Assert.That(saved.Status, Is.EqualTo(DeliveryStatus.Sent));
        Assert.That(saved.ProtectedPayload, Is.Null);
    }

    [Test]
    public async Task ConsumedChallengesAreNotDispatched()
    {
        var email = TestEnvironment.NewEmail();
        using var registration = await Env.RegisterAsync(email);
        await TestEnvironment.ExpectAsync(registration, HttpStatusCode.Accepted);
        var mail = await Env.MailAsync(email);
        using var completion = await Env.CompleteChallengeAsync(mail.Token);
        await TestEnvironment.ExpectAsync(completion, HttpStatusCode.OK);
        using var scope = Env.Factory.Services.CreateScope();
        Assert.That(
            await scope.ServiceProvider.GetRequiredService<IChallengeDeliveryService>().ClaimAsync(default),
            Is.Null
        );
        await using var db = Env.OwnerDb();
        Assert.That((await db.Deliveries.SingleAsync()).Status, Is.EqualTo(DeliveryStatus.Superseded));
    }

    [Test]
    public async Task BackgroundWorkerSendsQueuedEncryptedPayloadThroughRealSmtpAdapter()
    {
        await using var smtp = new SmtpServer("accepted");
        // The same service and database, with the mail settings pointing at the test mail server.
        await using var factory = Env.Factory.WithWebHostBuilder(builder =>
            builder.ConfigureAppConfiguration(
                (_, configuration) =>
                    configuration.AddInMemoryCollection(
                        new Dictionary<string, string?>
                        {
                            ["Smtp:Host"] = "127.0.0.1",
                            ["Smtp:Port"] = smtp.Port.ToString(),
                            ["Smtp:Security"] = "None",
                        }
                    )
            )
        );
        await RegisterAsync();
        using var worker = new ChallengeDeliveryWorker(
            factory.Services.GetRequiredService<IServiceScopeFactory>(),
            new() { WorkerEnabled = true },
            NullLogger<ChallengeDeliveryWorker>.Instance
        );
        await worker.StartAsync(default);
        try
        {
            var deadline = DateTimeOffset.UtcNow.AddSeconds(15);
            while (DateTimeOffset.UtcNow < deadline)
            {
                await using var db = Env.OwnerDb();
                if (await db.Deliveries.AnyAsync(d => d.Status == DeliveryStatus.Sent && d.ProtectedPayload == null))
                {
                    break;
                }

                await Task.Delay(100);
            }

            await using var final = Env.OwnerDb();
            Assert.That((await final.Deliveries.SingleAsync()).Status, Is.EqualTo(DeliveryStatus.Sent));
        }
        finally
        {
            await worker.StopAsync(default);
        }
    }
}
