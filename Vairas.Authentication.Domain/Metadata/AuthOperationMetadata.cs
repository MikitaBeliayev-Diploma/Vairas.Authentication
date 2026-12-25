namespace Vairas.Authentication.Domain.Metadata;

/// <summary>Limits and database names of <see cref="Entities.AuthOperation"/>.</summary>
public static class AuthOperationMetadata
{
    public const string TableName = "auth_operation";

    public const int FingerprintLength = 64;
}
