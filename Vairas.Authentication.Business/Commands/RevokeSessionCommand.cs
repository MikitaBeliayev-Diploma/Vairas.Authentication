namespace Vairas.Authentication.Business.Commands;

/// <param name="SessionId">The session to revoke; it must belong to the caller.</param>
/// <param name="OperationId">The caller's idempotency key.</param>
public sealed record RevokeSessionCommand(Guid SessionId, Guid OperationId);
