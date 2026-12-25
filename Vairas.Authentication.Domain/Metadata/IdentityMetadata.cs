namespace Vairas.Authentication.Domain.Metadata;

/// <summary>Limits and database names of <see cref="Entities.Identity"/>, shared by validation and mapping.</summary>
public static class IdentityMetadata
{
    public const string TableName = "identity";

    public const int LoginEmailMaxLength = 254;
    public const int SecurityStateMaxLength = 16;
}
