namespace Vairas.Authentication.Controllers.Identity.Responses;

/// <summary>Authoritative Authentication admission, not school authorization.</summary>
public sealed record SessionValidationResponse(bool Active, Guid IdentityId, Guid SessionId, DateTimeOffset ValidUntil);
