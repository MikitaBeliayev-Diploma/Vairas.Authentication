namespace Vairas.Authentication.Domain.Entities;

public enum RevocationReason
{
    UserRevoked,
    PasswordReset,

    /// <summary>Set by the database function <c>auth_rotate_refresh</c> when a consumed refresh token is presented again.</summary>
    RefreshReuse,
}
