namespace Vairas.Authentication.Security.Tokens;

/// <summary>A validated subject token and the user and session it was issued for.</summary>
public sealed record SubjectToken(ClaimsPrincipal Principal, JwtSecurityToken Token, Guid IdentityId, Guid SessionId);
