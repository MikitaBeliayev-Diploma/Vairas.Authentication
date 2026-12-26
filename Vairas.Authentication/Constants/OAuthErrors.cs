namespace Vairas.Authentication.Constants;

/// <summary>Values of the <c>error</c> field of an OAuth 2.0 error response (RFC 6749, RFC 8693, RFC 8707).</summary>
public static class OAuthErrors
{
    public const string InvalidClient = "invalid_client";
    public const string InvalidGrant = "invalid_grant";
    public const string InvalidRequest = "invalid_request";
    public const string InvalidScope = "invalid_scope";
    public const string InvalidTarget = "invalid_target";
    public const string UnsupportedGrantType = "unsupported_grant_type";
}
