namespace Vairas.Authentication.Controllers.Authentication.Responses;

/// <summary>User access and single-use refresh credentials.</summary>
public sealed record TokenPairResponse(
    string AccessToken,
    string RefreshToken,
    string TokenType,
    int ExpiresIn,
    Guid IdentityId,
    Guid SessionId
);
