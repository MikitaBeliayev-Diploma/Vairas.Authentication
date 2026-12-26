namespace Vairas.Authentication.Business.Commands;

/// <summary>The exact identity and session pair another service asks about.</summary>
public sealed record ValidateSessionCommand(Guid IdentityId, Guid SessionId);
