namespace Vairas.Authentication.Business.Interfaces;

/// <summary>Encrypts values that must be read back later; see <see cref="Constants.ProtectionPurposes"/>.</summary>
public interface ISecretProtector
{
    string Protect(string purpose, string value);
    string Unprotect(string purpose, string value);
}
