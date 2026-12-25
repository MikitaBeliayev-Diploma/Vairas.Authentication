namespace Vairas.Authentication.Persistence.Repositories;

public sealed class IdentityRepository(AuthDbContext db) : IIdentityRepository
{
    public Task<Identity?> FindByIdAsync(Guid identityId, CancellationToken ct)
    {
        return db.Identities.SingleOrDefaultAsync(x => x.IdentityId == identityId, ct);
    }

    public Task<Identity?> FindByLoginEmailAsync(string normalizedEmail, CancellationToken ct)
    {
        return db.Identities.SingleOrDefaultAsync(x => x.LoginEmail == normalizedEmail, ct);
    }

    public Task<PasswordCredential?> FindCredentialAsync(Guid identityId, CancellationToken ct)
    {
        return db.PasswordCredentials.SingleOrDefaultAsync(x => x.IdentityId == identityId, ct);
    }

    public Task<ExternalIdentity?> FindExternalAsync(string issuer, string subject, CancellationToken ct)
    {
        return db.ExternalIdentities.SingleOrDefaultAsync(x => x.Issuer == issuer && x.Subject == subject, ct);
    }

    public void Add(Identity identity)
    {
        db.Identities.Add(identity);
    }

    public void Add(PasswordCredential credential)
    {
        db.PasswordCredentials.Add(credential);
    }

    public void Add(ExternalIdentity externalIdentity)
    {
        db.ExternalIdentities.Add(externalIdentity);
    }
}
