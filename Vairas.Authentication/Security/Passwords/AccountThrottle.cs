namespace Vairas.Authentication.Security.Passwords;

/// <summary>
/// Limits attempts per login address in the memory of this instance. Addresses are kept only as keyed digests,
/// with a key that exists for the lifetime of the process.
/// </summary>
public sealed class AccountThrottle(TimeProvider clock) : IAccountThrottle, IDisposable
{
    private const int MaxTrackedAccounts = 10000;
    private const int LoginAttempts = 10;
    private const int OtherAttempts = 3;
    private static readonly TimeSpan LoginWindow = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan OtherWindow = TimeSpan.FromMinutes(15);

    private readonly MemoryCache cache = new(new MemoryCacheOptions { SizeLimit = MaxTrackedAccounts });
    private readonly byte[] key = RandomNumberGenerator.GetBytes(32);
    private readonly object gate = new();

    public void Check(string normalizedEmail, string operation)
    {
        var id = Convert.ToHexString(
            HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(operation + ":" + normalizedEmail))
        );
        var login = operation == ThrottledOperations.Login;
        lock (gate)
        {
            var now = clock.GetUtcNow();
            if (!cache.TryGetValue<ThrottleBucket>(id, out var bucket) || bucket is null || bucket.Until <= now)
            {
                bucket = new(now.Add(login ? LoginWindow : OtherWindow));
                cache.Set(id, bucket, new MemoryCacheEntryOptions { AbsoluteExpiration = bucket.Until, Size = 1 });
            }

            if (++bucket.Count > (login ? LoginAttempts : OtherAttempts))
            {
                throw new TooManyRequestsException();
            }
        }
    }

    public void Dispose()
    {
        cache.Dispose();
        CryptographicOperations.ZeroMemory(key);
    }
}
