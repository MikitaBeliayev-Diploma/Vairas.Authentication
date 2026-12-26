namespace Vairas.Authentication.Tests.Integrations;

/// <summary>The real SMTP adapter against a mail server on a loopback port; no database is involved.</summary>
[TestFixture, Category("Unit")]
public sealed class SmtpChallengeSenderTests
{
    [TestCase("accepted", DeliveryOutcome.Sent)]
    [TestCase("rejected", DeliveryOutcome.Failed)]
    [TestCase("temporary", DeliveryOutcome.Retry)]
    [TestCase("lost", DeliveryOutcome.Unknown)]
    public async Task RealSmtpAdapterDistinguishesAcceptanceRejectionAndUncertainDataOutcome(
        string mode,
        DeliveryOutcome expected
    )
    {
        await using var server = new SmtpServer(mode);
        var sender = Sender(server.Port);
        var secret = OpaqueSecret.Generate();
        var result = await sender.SendAsync(new("student@example.test", ChallengePurpose.VerifyEmail, secret), default);
        Assert.That(result.Outcome, Is.EqualTo(expected));
        if (expected == DeliveryOutcome.Sent)
        {
            using var message = MimeMessage.Load(new MemoryStream(Encoding.UTF8.GetBytes(server.Message)));
            Assert.That(message.TextBody, Does.Contain("#challengeToken=" + secret).And.Contain("purpose=VerifyEmail"));
            Assert.That(message.To.Mailboxes.Single().Address, Is.EqualTo("student@example.test"));
        }
    }

    [Test]
    public async Task PreConnectFailureIsRetryable()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        var sender = Sender(port);
        Assert.That(
            (
                await sender.SendAsync(
                    new("student@example.test", ChallengePurpose.ResetPassword, OpaqueSecret.Generate()),
                    default
                )
            ).Outcome,
            Is.EqualTo(DeliveryOutcome.Retry)
        );
    }

    private static SmtpChallengeSender Sender(int port)
    {
        return new(
            new()
            {
                Host = "127.0.0.1",
                Port = port,
                Security = "None",
                Sender = "auth@example.test",
                ChallengePage = "https://frontend.test/auth/challenge",
            }
        );
    }
}
