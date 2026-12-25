using System.Security.Cryptography;
using Isopoh.Cryptography.Argon2;
using Microsoft.AspNetCore.DataProtection;
using Vairas.Authentication.Business;

namespace Vairas.Authentication.Security;

public sealed class PasswordHasher : IPasswordHasher, IDisposable
{
    private readonly SemaphoreSlim slots = new(2, 2);
    private readonly string dummy;

    // Successful workload verifications: (client, stored hash) -> keyed digest of the secret and its expiry.
    private static readonly TimeSpan WorkloadMemory = TimeSpan.FromMinutes(10);
    private readonly byte[] workloadKey = RandomNumberGenerator.GetBytes(32);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<
        (string Client, string Hash),
        (byte[] Digest, DateTimeOffset Until)
    > workloads = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, object> workloadGates = new(
        StringComparer.Ordinal
    );

    public PasswordHasher() => dummy = Hash(AuthPolicy.RandomSecret());

    public string Hash(string password)
    {
        if (!slots.Wait(0))
        {
            throw new TooManyRequestsException("RATE_LIMITED", "Try again later.");
        }

        try
        {
            return Argon2.Hash(
                password,
                timeCost: 3,
                memoryCost: 65536,
                parallelism: 1,
                type: Argon2Type.HybridAddressing
            );
        }
        finally
        {
            slots.Release();
        }
    }

    public bool Verify(string hash, string password)
    {
        if (!slots.Wait(0))
        {
            throw new TooManyRequestsException("RATE_LIMITED", "Try again later.");
        }

        try
        {
            return Argon2.Verify(hash, password);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or IndexOutOfRangeException)
        {
            return false;
        }
        finally
        {
            slots.Release();
        }
    }

    public void DummyVerify(string password) => Verify(dummy, password);

    /// <summary>
    /// Every assistant request exchanges several tokens, each presenting the workload secret. Running the memory-hard
    /// hash for each of them let two concurrent requests exhaust the hashing slots and refuse the third (429).
    /// A correct secret is therefore remembered for ten minutes as a keyed digest; a wrong secret is never
    /// remembered and always pays the full hash.
    /// </summary>
    public bool VerifyWorkload(string client, string hash, string secret)
    {
        var digest = HMACSHA256.HashData(workloadKey, System.Text.Encoding.UTF8.GetBytes(client + "\n" + secret));
        bool Remembered() =>
            workloads.TryGetValue((client, hash), out var known)
            && known.Until > DateTimeOffset.UtcNow
            && CryptographicOperations.FixedTimeEquals(known.Digest, digest);
        if (Remembered())
        {
            return true;
        }
        // One full verification per client at a time: the others wait for it instead of competing for the slots.
        lock (workloadGates.GetOrAdd(client, _ => new object()))
        {
            if (Remembered())
            {
                return true;
            }

            if (!Verify(hash, secret))
            {
                return false;
            }

            workloads[(client, hash)] = (digest, DateTimeOffset.UtcNow.Add(WorkloadMemory));
            return true;
        }
    }

    public void Dispose()
    {
        slots.Dispose();
        CryptographicOperations.ZeroMemory(workloadKey);
    }
}
