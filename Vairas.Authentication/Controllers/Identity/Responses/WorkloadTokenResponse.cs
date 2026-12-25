namespace Vairas.Authentication.Controllers.Identity.Responses;

/// <summary>OAuth 2.0 token response, using the standard field names. A token exchange also names the issued token type.</summary>
public sealed record WorkloadTokenResponse(
    [property: JsonPropertyName("access_token")] string AccessToken,
    [property: JsonPropertyName("token_type")] string TokenType,
    [property: JsonPropertyName("expires_in")] int ExpiresIn,
    [property: JsonPropertyName("scope")] string Scope,
    [property: JsonPropertyName("issued_token_type"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        string? IssuedTokenType = null
);
