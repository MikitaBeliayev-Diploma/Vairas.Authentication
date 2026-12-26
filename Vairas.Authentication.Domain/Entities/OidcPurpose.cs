namespace Vairas.Authentication.Domain.Entities;

public enum OidcPurpose
{
    /// <summary>Sign in with the external account, creating an identity on the first visit.</summary>
    Login,

    /// <summary>Attach the external account to the identity that is already signed in.</summary>
    Link,
}
