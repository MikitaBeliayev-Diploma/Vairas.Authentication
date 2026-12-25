namespace Vairas.Authentication.Business.Interfaces;

public interface IPasswordHasher
{
    string Hash(string password);
    bool Verify(string hash, string password);

    /// <summary>Spends the time of a real verification when there is no hash to check, so timing does not reveal that.</summary>
    void DummyVerify(string password);

    /// <summary>
    /// Verifies the secret of a workload client. Implementations may remember a successful verification for a short
    /// time: workload secrets are long random values checked on every token request, unlike a person's password.
    /// </summary>
    bool VerifyWorkload(string client, string hash, string secret)
    {
        return Verify(hash, secret);
    }
}
