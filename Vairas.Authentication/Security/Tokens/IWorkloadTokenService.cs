namespace Vairas.Authentication.Security.Tokens;

public interface IWorkloadTokenService
{
    /// <summary>Issues a token to a service that proved its client secret, for the scopes it is allowed.</summary>
    IssuedToken Issue(string grantType, string clientId, string clientSecret, string scope);

    /// <summary>Whether the caller's token carries the scope and its client is still configured with it.</summary>
    bool Allowed(ClaimsPrincipal caller, string requiredScope);
}
