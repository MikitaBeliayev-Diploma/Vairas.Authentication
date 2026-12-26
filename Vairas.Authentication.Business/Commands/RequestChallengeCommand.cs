namespace Vairas.Authentication.Business.Commands;

public sealed record RequestChallengeCommand(string Email, ChallengePurpose Purpose);
