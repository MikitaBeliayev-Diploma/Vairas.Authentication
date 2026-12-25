namespace Vairas.Authentication.Business.Commands;

/// <param name="ChallengeToken">The secret from the emailed link.</param>
/// <param name="NewPassword">Required to reset a password, not allowed when verifying an address.</param>
public sealed record CompleteChallengeCommand(string ChallengeToken, string? NewPassword);
