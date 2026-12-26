namespace Vairas.Authentication.Business.Constants;

/// <summary>
/// Event types written to the audit log by the application. A completed challenge is recorded under the name of
/// its purpose; refresh rotation events are written by the database function.
/// </summary>
public static class SecurityEventTypes
{
    public const string ChallengeRequested = "ChallengeRequested";
    public const string Login = "Login";
    public const string Registered = "Registered";
    public const string SessionCreated = "SessionCreated";
    public const string SessionRevocationRejected = "SessionRevocationRejected";
    public const string SessionRevoked = "SessionRevoked";
}
