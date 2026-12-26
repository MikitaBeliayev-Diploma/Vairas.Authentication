namespace Vairas.Authentication.Security.Protection;

public sealed class SecretProtector(IDataProtectionProvider provider) : ISecretProtector
{
    public string Protect(string purpose, string value)
    {
        return CreateProtector(purpose).Protect(value);
    }

    public string Unprotect(string purpose, string value)
    {
        try
        {
            return CreateProtector(purpose).Unprotect(value);
        }
        catch (CryptographicException exception)
        {
            // The key ring is missing the key, or the value was protected for another purpose.
            throw new ServiceUnavailableException(innerException: exception);
        }
    }

    private IDataProtector CreateProtector(string purpose)
    {
        return provider.CreateProtector(
            SecurityConstants.DataProtectionApplicationName,
            purpose,
            SecurityConstants.DataProtectionVersion
        );
    }
}
