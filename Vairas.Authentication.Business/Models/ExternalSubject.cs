namespace Vairas.Authentication.Business.Models;

/// <summary>Who the external provider says has signed in.</summary>
public sealed record ExternalSubject(string Issuer, string Subject);
