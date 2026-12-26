namespace Vairas.Authentication.Persistence.Repositories;

public sealed class SecurityEventRepository(AuthDbContext db) : ISecurityEventRepository
{
    public void Add(SecurityEvent securityEvent)
    {
        db.SecurityEvents.Add(securityEvent);
    }
}
