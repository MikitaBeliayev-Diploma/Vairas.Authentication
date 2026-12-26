namespace Vairas.Authentication.Business.Models;

/// <summary>What is read about an account before its password is checked outside any transaction.</summary>
internal sealed record LoginSnapshot(Guid? IdentityId, long? CredentialRevision, string? PasswordHash);
