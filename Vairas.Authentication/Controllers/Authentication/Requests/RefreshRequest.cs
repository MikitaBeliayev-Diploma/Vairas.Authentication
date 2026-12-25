namespace Vairas.Authentication.Controllers.Authentication.Requests;

/// <summary>A request authenticated by a one-use opaque refresh credential.</summary>
public sealed record RefreshRequest(string RefreshToken);
