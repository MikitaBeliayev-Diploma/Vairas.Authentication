namespace Vairas.Authentication.Controllers.Authentication.Responses;

/// <summary>The session affected by a completed revocation.</summary>
public sealed record SessionRevocationResponse(Guid SessionId);
