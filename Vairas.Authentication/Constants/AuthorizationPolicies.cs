namespace Vairas.Authentication.Constants;

/// <summary>Names of the authorization policies. A workload policy is named after the token scope it requires.</summary>
public static class AuthorizationPolicies
{
    public const string IdentityValidate = "identity.validate";
    public const string IdentityContactRead = "identity.contact.read";
}
