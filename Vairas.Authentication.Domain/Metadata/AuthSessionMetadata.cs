namespace Vairas.Authentication.Domain.Metadata;

/// <summary>Limits and database names of <see cref="Entities.AuthSession"/>.</summary>
public static class AuthSessionMetadata
{
    public const string TableName = "auth_session";

    public const int AuthMethodMaxLength = 16;
    public const int RevocationReasonMaxLength = 40;
}
