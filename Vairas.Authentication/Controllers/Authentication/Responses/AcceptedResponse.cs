namespace Vairas.Authentication.Controllers.Authentication.Responses;

/// <summary>A deliberately non-disclosing acknowledgment.</summary>
public sealed record AcceptedResponse(string Message = "Request accepted.");
