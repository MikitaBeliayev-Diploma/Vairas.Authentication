namespace Vairas.Authentication.Controllers.Identity.Requests;

/// <summary>
/// An OAuth 2.0 token request of another service: client credentials, or a token exchange, which also carries
/// the subject token and its target. User password grants are not supported.
/// </summary>
public sealed record WorkloadTokenRequest
{
    [FromForm(Name = "subject_token")]
    public string SubjectToken { get; init; } = "";

    [FromForm(Name = "subject_token_type")]
    public string SubjectTokenType { get; init; } = "";

    [FromForm(Name = "requested_token_type")]
    public string? RequestedTokenType { get; init; }

    [FromForm(Name = "resource")]
    public string Resource { get; init; } = "";

    [FromForm(Name = "lesson_action")]
    public string? LessonAction { get; init; }

    [FromForm(Name = "school_id")]
    public string SchoolId { get; init; } = "";

    [Required, FromForm(Name = "grant_type")]
    public string GrantType { get; init; } = "";

    [Required, FromForm(Name = "client_id")]
    public string ClientId { get; init; } = "";

    [Required, FromForm(Name = "client_secret")]
    public string ClientSecret { get; init; } = "";

    [Required, FromForm(Name = "scope")]
    public string Scope { get; init; } = "";
}
