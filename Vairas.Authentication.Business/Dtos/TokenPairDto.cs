namespace Vairas.Authentication.Business.Dtos;

/// <summary>An access token and the single-use refresh secret of its session.</summary>
public sealed record TokenPairDto(
    string AccessToken,
    string RefreshToken,
    string TokenType,
    int ExpiresIn,
    Guid IdentityId,
    Guid SessionId
);
