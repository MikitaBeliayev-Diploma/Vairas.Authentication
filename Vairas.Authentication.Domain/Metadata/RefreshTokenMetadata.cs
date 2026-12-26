namespace Vairas.Authentication.Domain.Metadata;

/// <summary>Limits and database names of <see cref="Entities.RefreshToken"/>.</summary>
public static class RefreshTokenMetadata
{
    public const string TableName = "refresh_token";

    /// <summary>At most one token of a session is neither consumed nor revoked.</summary>
    public const string LiveTokenIndex = "ux_refresh_live";

    /// <summary>A session has one first token.</summary>
    public const string RootTokenIndex = "ux_refresh_root";

    public const int SecretDigestLength = 64;
}
