namespace Vairas.Authentication.Business.Constants;

/// <summary>Operations whose attempts are counted per login address.</summary>
public static class ThrottledOperations
{
    public const string Challenge = "challenge";
    public const string Login = "login";
    public const string Registration = "registration";
}
