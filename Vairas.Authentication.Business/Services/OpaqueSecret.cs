namespace Vairas.Authentication.Business.Services;

/// <summary>
/// Random secrets handed to clients (refresh tokens, challenge tokens, OIDC state). Only their digests are stored.
/// </summary>
public static class OpaqueSecret
{
    /// <summary>32 random bytes in unpadded base64url.</summary>
    public const int Length = 43;

    public static string Generate()
    {
        return Convert
            .ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    public static string Digest(string value)
    {
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    }

    /// <summary>Compares two digests in constant time.</summary>
    public static bool DigestsEqual(string first, string second)
    {
        return first.Length == second.Length
            && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(first), Encoding.UTF8.GetBytes(second));
    }
}
