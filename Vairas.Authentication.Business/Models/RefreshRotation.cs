namespace Vairas.Authentication.Business.Models;

/// <summary>What the database function that exchanges a refresh token for its successor answered.</summary>
public sealed record RefreshRotation(string Outcome, Guid? IdentityId, Guid? SessionId)
{
    public const string RotatedOutcome = "Rotated";

    public bool IsRotated => Outcome == RotatedOutcome && IdentityId is not null && SessionId is not null;
}
