namespace Vairas.Authentication.Security.Tokens;

/// <summary>
/// The fields of a token exchange request (RFC 8693) as they arrived. The subject token is the token of the user
/// on whose behalf the client acts; the resource is the service the new token is for (RFC 8707); the school limits
/// the delegation; the lesson action is the exact confirmed action, when the token is to execute one.
/// </summary>
public sealed record ExchangeTokenCommand(
    string ClientId,
    string ClientSecret,
    string SubjectToken,
    string SubjectTokenType,
    string? RequestedTokenType,
    string Resource,
    string Scope,
    string SchoolId,
    string? LessonAction = null
);
