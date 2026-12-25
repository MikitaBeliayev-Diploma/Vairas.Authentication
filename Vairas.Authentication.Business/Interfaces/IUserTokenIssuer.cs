namespace Vairas.Authentication.Business.Interfaces;

public interface IUserTokenIssuer
{
    int LifetimeSeconds { get; }
    string Issue(Guid identityId, Guid sessionId, DateTimeOffset now, DateTimeOffset expiresAt);
}
