namespace Vairas.Authentication.Business.Constants;

/// <summary>Separate encryption purposes: a value protected for one cannot be read back under another.</summary>
public static class ProtectionPurposes
{
    public const string Health = "health";
    public const string Mail = "mail";
    public const string Oidc = "oidc";
}
