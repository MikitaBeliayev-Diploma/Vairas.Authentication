namespace Vairas.Authentication.Domain.Metadata;

/// <summary>Limits and database names of <see cref="Entities.ExternalIdentity"/>, shared by validation and mapping.</summary>
public static class ExternalIdentityMetadata
{
    public const string TableName = "external_identity";

    public const int IssuerMaxLength = 512;
    public const int SubjectMaxLength = 255;
}
