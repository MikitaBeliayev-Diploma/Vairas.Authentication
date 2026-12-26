namespace Vairas.Authentication.Business.Services;

public static class OperationFingerprint
{
    /// <summary>
    /// What a revocation was asked to do. It is stored with the idempotency key; the same key with another
    /// fingerprint is a conflict. The text is versioned because stored fingerprints must keep matching.
    /// </summary>
    public static string ForRevocation(Guid identityId, Guid targetSessionId)
    {
        return OpaqueSecret.Digest($"v1:RevokeSession:{identityId:D}:{targetSessionId:D}");
    }
}
