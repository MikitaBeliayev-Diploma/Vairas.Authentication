namespace Vairas.Authentication.Business.Models;

/// <summary>The signed-in caller: the identity and the session its token was issued for.</summary>
public sealed record UserActor(Guid IdentityId, Guid SessionId);
