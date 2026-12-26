namespace Vairas.Authentication.Controllers.Identity.Requests;

/// <summary>Exact identity/session pair to validate.</summary>
public sealed record SessionValidationRequest(Guid IdentityId, Guid SessionId);
