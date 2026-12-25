namespace Vairas.Authentication.Security.Tokens;

/// <summary>Upper bounds of the fields of a token request; longer values are refused before any work is done.</summary>
public static class TokenRequestLimits
{
    public const int ClientIdMaxLength = 128;
    public const int ClientSecretMaxLength = 256;
    public const int ScopeMaxLength = 4096;
    public const int ResourceMaxLength = 2048;
    public const int SubjectTokenMaxLength = 16384;
}
