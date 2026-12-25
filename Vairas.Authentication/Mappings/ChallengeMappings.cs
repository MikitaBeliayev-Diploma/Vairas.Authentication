namespace Vairas.Authentication.Mappings;

public static class ChallengeMappings
{
    public static RequestChallengeCommand ToCommand(this ChallengeRequest request)
    {
        return new(request.Email, ParsePurpose(request.Purpose));
    }

    public static CompleteChallengeCommand ToCommand(this ChallengeCompletionRequest request)
    {
        return new(request.ChallengeToken, request.NewPassword);
    }

    /// <summary>Only the exact names are accepted, not numbers or another letter case.</summary>
    private static ChallengePurpose ParsePurpose(string purpose)
    {
        return purpose switch
        {
            nameof(ChallengePurpose.VerifyEmail) => ChallengePurpose.VerifyEmail,
            nameof(ChallengePurpose.ResetPassword) => ChallengePurpose.ResetPassword,
            _ => throw new BadRequestException(),
        };
    }
}
