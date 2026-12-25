namespace Vairas.Authentication.Domain.Metadata;

/// <summary>Limits and database names of <see cref="Entities.PasswordCredential"/>.</summary>
public static class PasswordCredentialMetadata
{
    public const string TableName = "password_credential";

    public const int NewPasswordMinLength = 12;
    public const int PasswordMaxLength = 128;
}
