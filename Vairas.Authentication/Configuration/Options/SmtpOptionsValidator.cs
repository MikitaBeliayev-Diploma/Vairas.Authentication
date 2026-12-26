namespace Vairas.Authentication.Configuration.Options;

public sealed class SmtpOptionsValidator(IHostEnvironment environment) : IValidateOptions<SmtpOptions>
{
    private static readonly string[] LocalHosts = ["localhost", "127.0.0.1", "::1"];

    public ValidateOptionsResult Validate(string? name, SmtpOptions smtp)
    {
        if (
            !Enum.TryParse<SecureSocketOptions>(smtp.Security, out var security)
            || security
                is not (SecureSocketOptions.StartTls or SecureSocketOptions.SslOnConnect or SecureSocketOptions.None)
            || smtp.Port is < 1 or > 65535
            || string.IsNullOrWhiteSpace(smtp.Host)
            || !IsMailboxAddress(smtp.Sender)
            || !HttpsUrl.IsValid(smtp.ChallengePage)
        )
        {
            return ValidateOptionsResult.Fail("Configure SMTP, its sender and the HTTPS frontend challenge page.");
        }

        if (
            security == SecureSocketOptions.None
            && (environment.IsProduction() || !LocalHosts.Contains(smtp.Host, StringComparer.Ordinal))
        )
        {
            return ValidateOptionsResult.Fail("Unencrypted SMTP is limited to explicit local development.");
        }

        if ((smtp.Username is null) != (smtp.Password is null))
        {
            return ValidateOptionsResult.Fail("Supply both SMTP username and password, or neither.");
        }

        return ValidateOptionsResult.Success;
    }

    private static bool IsMailboxAddress(string value)
    {
        return System.Net.Mail.MailAddress.TryCreate(value, out var parsed) && parsed.Address == value;
    }
}
