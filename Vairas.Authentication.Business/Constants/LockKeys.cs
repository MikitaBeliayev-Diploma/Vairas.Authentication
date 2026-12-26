namespace Vairas.Authentication.Business.Constants;

/// <summary>
/// Names of the locks that serialize work on one subject. The texts are hashed into the lock ID, so every running
/// instance must build them the same way.
/// </summary>
public static class LockKeys
{
    public static string Email(string normalizedEmail)
    {
        return "email:" + normalizedEmail;
    }

    public static string Identity(Guid identityId)
    {
        return "identity:" + identityId.ToString("D");
    }

    public static string Operation(Guid operationId)
    {
        return "operation:" + operationId.ToString("D");
    }

    public static string OidcRequest(string stateDigest)
    {
        return "oidc:" + stateDigest;
    }

    public static string ExternalSubject(string issuer, string subject)
    {
        return "external:" + issuer + "|" + subject;
    }
}
