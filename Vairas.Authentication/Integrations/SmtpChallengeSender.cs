namespace Vairas.Authentication.Integrations;

public sealed class SmtpChallengeSender(SmtpOptions options) : IChallengeSender
{
    private const string VerifyEmailSubject = "Verify your Vairas email";
    private const string ResetPasswordSubject = "Reset your Vairas password";

    public async Task<DeliveryAttempt> SendAsync(ChallengeMail mail, CancellationToken ct)
    {
        using var client = new SmtpClient { Timeout = IntegrationConstants.SmtpTimeoutMilliseconds };
        // Once the message has been handed over, a failure no longer proves that it was not delivered.
        var handedOver = false;
        try
        {
            await client.ConnectAsync(
                options.Host,
                options.Port,
                Enum.Parse<SecureSocketOptions>(options.Security),
                ct
            );
            if (options.Username is not null)
            {
                await client.AuthenticateAsync(options.Username, options.Password!, ct);
            }

            var message = CreateMessage(mail);
            handedOver = true;
            await client.SendAsync(message, ct);
            await DisconnectQuietlyAsync(client, ct);
            return new(DeliveryOutcome.Sent);
        }
        catch (SmtpCommandException exception)
        {
            // 4xx is the server's "try again later"; 5xx is final.
            var temporary = (int)exception.StatusCode is >= 400 and < 500;
            return temporary
                ? new(DeliveryOutcome.Retry, DeliveryErrorCodes.SmtpTemporaryRejection)
                : new(DeliveryOutcome.Failed, DeliveryErrorCodes.SmtpPermanentRejection);
        }
        catch (Exception exception)
            when (exception
                    is IOException
                        or MailKit.ProtocolException
                        or MailKit.ServiceNotConnectedException
                        or MailKit.ServiceNotAuthenticatedException
                        or System.Net.Sockets.SocketException
                        or System.Security.Authentication.AuthenticationException
                        or OperationCanceledException
            )
        {
            return handedOver
                ? new(DeliveryOutcome.Unknown, DeliveryErrorCodes.SmtpOutcomeUnknown)
                : new(DeliveryOutcome.Retry, DeliveryErrorCodes.SmtpUnavailable);
        }
    }

    /// <summary>The server has already accepted the message; a failed goodbye must not turn that into a retry.</summary>
    private static async Task DisconnectQuietlyAsync(SmtpClient client, CancellationToken ct)
    {
        try
        {
            await client.DisconnectAsync(true, ct);
        }
        catch (Exception exception)
            when (exception is IOException or MailKit.ProtocolException or OperationCanceledException) { }
    }

    private MimeMessage CreateMessage(ChallengeMail mail)
    {
        var message = new MimeMessage();
        message.From.Add(MailboxAddress.Parse(options.Sender));
        message.To.Add(MailboxAddress.Parse(mail.Recipient));
        message.Subject = mail.Purpose == ChallengePurpose.VerifyEmail ? VerifyEmailSubject : ResetPasswordSubject;
        // The token travels in the fragment of the link: browsers do not send a fragment to the server, so the
        // secret stays out of web-server access logs.
        var fragment = QueryHelpers.AddQueryString(
            "",
            new Dictionary<string, string?> { ["challengeToken"] = mail.Token, ["purpose"] = mail.Purpose.ToString() }
        );
        message.Body = new TextPart("plain")
        {
            Text =
                "Open this link to continue:\n"
                + options.ChallengePage
                + "#"
                + fragment.TrimStart('?')
                + "\nIf you did not request this, ignore this email. This link is single use.",
        };
        return message;
    }
}
