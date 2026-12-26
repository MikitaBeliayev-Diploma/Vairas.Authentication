namespace Vairas.Authentication.Controllers.Authentication.Requests;

/// <summary>Request a verification or password-reset email.</summary>
public sealed record ChallengeRequest(string Email, string Purpose);
