namespace Vairas.Authentication.Utils;

/// <summary>
/// The cookie that binds a started external sign-in to the browser. Its name is derived from the state value,
/// so several sign-ins started in one browser do not overwrite each other.
/// </summary>
public static class OidcCookie
{
    private const int NameDigestLength = 24;

    public static string NameFor(string state)
    {
        return ApiConstants.OidcCookiePrefix + OpaqueSecret.Digest(state)[..NameDigestLength];
    }

    /// <param name="sameSite">The configured SameSite mode.</param>
    /// <param name="maxAge">How long the cookie lives; omitted when the cookie is being deleted.</param>
    public static CookieOptions CreateOptions(string sameSite, TimeSpan? maxAge = null)
    {
        return new CookieOptions
        {
            Secure = true,
            HttpOnly = true,
            SameSite = Enum.Parse<SameSiteMode>(sameSite),
            Path = "/",
            MaxAge = maxAge,
            IsEssential = maxAge is not null,
        };
    }
}
