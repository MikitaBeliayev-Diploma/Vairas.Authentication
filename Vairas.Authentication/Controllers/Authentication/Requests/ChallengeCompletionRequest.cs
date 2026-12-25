namespace Vairas.Authentication.Controllers.Authentication.Requests;

/// <summary>Consume an emailed challenge; ResetPassword requires NewPassword.</summary>
public sealed record ChallengeCompletionRequest(string ChallengeToken, string? NewPassword);
