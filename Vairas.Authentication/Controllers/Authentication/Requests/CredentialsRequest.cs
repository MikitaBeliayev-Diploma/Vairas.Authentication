namespace Vairas.Authentication.Controllers.Authentication.Requests;

/// <summary>Local credentials for registration or login.</summary>
public sealed record CredentialsRequest(string Email, string Password);
