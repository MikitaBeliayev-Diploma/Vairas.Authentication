namespace Vairas.Authentication.Domain.Entities;

/// <summary>
/// A sign-in started at an external provider and not yet finished. It is bound to the browser that started it and
/// can be completed once.
/// </summary>
public sealed class OidcRequest
{
    public required Guid RequestId { get; set; }
    public OidcPurpose Purpose { get; set; }
    public string Issuer { get; set; } = "";
    public string StateDigest { get; set; } = "";
    public string BrowserDigest { get; set; } = "";
    public string NonceDigest { get; set; } = "";
    public string PkceVerifierCiphertext { get; set; } = "";
    public string RedirectUri { get; set; } = "";
    public Guid? LinkIdentityId { get; set; }
    public Guid? LinkSessionId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? ConsumedAt { get; set; }

    public bool IsClaimable(DateTimeOffset now)
    {
        return ConsumedAt is null && ExpiresAt > now;
    }

    public void Consume(DateTimeOffset now)
    {
        ConsumedAt = now;
    }
}
