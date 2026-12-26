namespace Vairas.Authentication.Business.Dtos;

/// <summary>The verified login address of an identity, if it may be written to, and a revision of that answer.</summary>
public sealed record VerifiedEmailDto(
    Guid IdentityId,
    bool Eligible,
    string? Email,
    string Revision,
    DateTimeOffset ValidUntil
);
