namespace Vairas.Authentication.Persistence.DataAccess;

/// <summary>The row returned by the database function <c>auth_rotate_refresh</c>.</summary>
internal sealed class RefreshRotationRow
{
    public string Outcome { get; set; } = "";
    public Guid? IdentityId { get; set; }
    public Guid? SessionId { get; set; }
}
