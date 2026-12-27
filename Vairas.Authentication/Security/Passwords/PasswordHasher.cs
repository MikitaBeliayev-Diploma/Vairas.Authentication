namespace Vairas.Authentication.Security.Passwords;

public sealed class PasswordHasher : IPasswordHasher, IDisposable
{
    private readonly SemaphoreSlim slots = new(2, 2);
    private readonly string dummy;

    // Successful workload verifications: (client, stored hash) -> keyed digest of the secret and its expiry.
    private static readonly TimeSpan WorkloadMemory = TimeSpan.FromMinutes(10);

    // Shorter than the five seconds after which the calling services give up.
    private static readonly TimeSpan WorkloadWait = TimeSpan.FromSeconds(3);
    private readonly byte[] workloadKey = RandomNumberGenerator.GetBytes(32);
    private readonly ConcurrentDictionary<
        (string Client, string Hash),
        (byte[] Digest, DateTimeOffset Until)
    > workloads = new();
    private readonly ConcurrentDictionary<string, object> workloadGates = new(StringComparer.Ordinal);

    public PasswordHasher()
    {
        dummy = Hash(OpaqueSecret.Generate());
    }

    public string Hash(string password)
    {
        if (!slots.Wait(0))
        {
            throw new TooManyRequestsException();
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
        return Verify(hash, password, TimeSpan.Zero);
    }

    private bool Verify(string hash, string password, TimeSpan wait)
    {
        if (!slots.Wait(wait))
        {
            throw new TooManyRequestsException();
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

    public void DummyVerify(string password)
    {
        Verify(dummy, password);
    }

    /// <summary>
    /// Every assistant request exchanges several tokens, each presenting the workload secret. Running the memory-hard
    /// hash for each of them let two concurrent requests exhaust the hashing slots and refuse the third (429).
    /// A correct secret is therefore remembered for ten minutes as a keyed digest; a wrong secret is never
    /// remembered and always pays the full hash. When the memory of several workloads runs out together, they wait
    /// for a slot: a refusal here would fail the user's request in the calling service.
    /// </summary>
    public bool VerifyWorkload(string client, string hash, string secret)
    {
        var digest = HMACSHA256.HashData(workloadKey, Encoding.UTF8.GetBytes(client + "\n" + secret));
        bool Remembered()
        {
            return workloads.TryGetValue((client, hash), out var known)
                && known.Until > DateTimeOffset.UtcNow
                && CryptographicOperations.FixedTimeEquals(known.Digest, digest);
        }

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

            if (!Verify(hash, secret, WorkloadWait))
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
