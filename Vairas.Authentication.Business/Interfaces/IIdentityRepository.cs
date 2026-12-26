namespace Vairas.Authentication.Business.Interfaces;

/// <summary>Identities with their password credentials and linked external accounts.</summary>
public interface IIdentityRepository
{
    Task<Identity?> FindByIdAsync(Guid identityId, CancellationToken ct);
    Task<Identity?> FindByLoginEmailAsync(string normalizedEmail, CancellationToken ct);
    Task<PasswordCredential?> FindCredentialAsync(Guid identityId, CancellationToken ct);
    Task<ExternalIdentity?> FindExternalAsync(string issuer, string subject, CancellationToken ct);
    void Add(Identity identity);
    void Add(PasswordCredential credential);
    void Add(ExternalIdentity externalIdentity);
}
