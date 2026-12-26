namespace Vairas.Authentication.Business.Dtos;

/// <summary>Whether the session admits the identity now, and until when the answer may be relied on.</summary>
public sealed record SessionValidationDto(bool Active, Guid IdentityId, Guid SessionId, DateTimeOffset ValidUntil);
