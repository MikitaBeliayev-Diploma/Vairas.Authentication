namespace Vairas.Authentication.Business.Interfaces;

public interface IAccountThrottle
{
    /// <summary>Counts an attempt and refuses it when the address has had too many for this operation.</summary>
    void Check(string normalizedEmail, string operation);
}
