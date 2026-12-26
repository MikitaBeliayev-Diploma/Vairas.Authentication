namespace Vairas.Authentication.Business.Models;

/// <summary>Ties the security events of one request together.</summary>
public sealed record AuditContext(Guid CorrelationId);
