namespace Vairas.Authentication.Domain.Metadata;

/// <summary>Limits and database names of <see cref="Entities.OidcRequest"/>, shared by validation and mapping.</summary>
public static class OidcRequestMetadata
{
    public const string TableName = "oidc_request";

    public const int PurposeMaxLength = 8;
    public const int IssuerMaxLength = ExternalIdentityMetadata.IssuerMaxLength;
    public const int DigestLength = 64;
    public const int RedirectUriMaxLength = 1024;
}
