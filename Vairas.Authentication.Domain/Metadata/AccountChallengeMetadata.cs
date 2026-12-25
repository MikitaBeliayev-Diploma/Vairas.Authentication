namespace Vairas.Authentication.Domain.Metadata;

/// <summary>Limits and database names of <see cref="Entities.AccountChallenge"/>.</summary>
public static class AccountChallengeMetadata
{
    public const string TableName = "account_challenge";

    /// <summary>An identity has at most one open challenge per purpose.</summary>
    public const string LiveChallengeIndex = "ux_challenge_live";

    public const int PurposeMaxLength = 20;
    public const int LoginEmailMaxLength = IdentityMetadata.LoginEmailMaxLength;
    public const int SecretDigestLength = 64;
}
