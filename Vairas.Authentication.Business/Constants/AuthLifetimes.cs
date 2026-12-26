namespace Vairas.Authentication.Business.Constants;

public static class AuthLifetimes
{
    public static readonly TimeSpan Session = TimeSpan.FromDays(30);
    public static readonly TimeSpan RefreshToken = TimeSpan.FromDays(7);
    public static readonly TimeSpan EmailVerification = TimeSpan.FromHours(24);
    public static readonly TimeSpan PasswordReset = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan OidcRequest = TimeSpan.FromMinutes(10);

    /// <summary>How long another service may rely on an answer about a session or a verified address.</summary>
    public static readonly TimeSpan Admission = TimeSpan.FromSeconds(30);
}
