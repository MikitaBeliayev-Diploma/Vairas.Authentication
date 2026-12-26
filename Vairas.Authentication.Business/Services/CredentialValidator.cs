namespace Vairas.Authentication.Business.Services;

/// <summary>Checks the shape of what a caller sends before any work is done with it.</summary>
public static class CredentialValidator
{
    /// <summary>The login address in the one form it is stored and compared in: trimmed, lower case, printable ASCII.</summary>
    public static string NormalizeEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email) || email.Length > IdentityMetadata.LoginEmailMaxLength)
        {
            throw new BadRequestException();
        }

        var value = email.Trim().ToLowerInvariant();
        if (
            value.Any(c => c < 33 || c > 126)
            || !MailAddress.TryCreate(value, out var address)
            || address.Address != value
        )
        {
            throw new BadRequestException();
        }

        return value;
    }

    /// <param name="creating">A new password has a minimum length; an existing one is only checked for being present.</param>
    public static void ValidatePassword(string? password, bool creating)
    {
        var minLength = creating ? PasswordCredentialMetadata.NewPasswordMinLength : 1;
        if (
            password is null
            || password.Length > PasswordCredentialMetadata.PasswordMaxLength
            || password.Length < minLength
        )
        {
            throw new BadRequestException();
        }
    }

    public static void ValidateSecret(string? secret)
    {
        if (
            secret is null
            || secret.Length != OpaqueSecret.Length
            || secret.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
        )
        {
            throw new BadRequestException();
        }
    }
}
