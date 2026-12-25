namespace Vairas.Authentication.Integrations;

/// <summary>An ID token whose signature, issuer, audience and lifetime were checked.</summary>
internal sealed record ValidatedIdToken(ClaimsPrincipal Principal, JwtSecurityToken Token);
