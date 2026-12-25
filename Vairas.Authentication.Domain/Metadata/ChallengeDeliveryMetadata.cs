namespace Vairas.Authentication.Domain.Metadata;

/// <summary>Limits and database names of <see cref="Entities.ChallengeDelivery"/>.</summary>
public static class ChallengeDeliveryMetadata
{
    public const string TableName = "challenge_delivery";

    public const int StatusMaxLength = 16;
    public const int LastErrorCodeMaxLength = 80;
}
