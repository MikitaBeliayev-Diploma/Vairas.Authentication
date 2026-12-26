namespace Vairas.Authentication.Domain.Entities;

/// <summary>How the person proved who they are when the session was opened.</summary>
public enum AuthMethod
{
    Password,
    Oidc,
}
