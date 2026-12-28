namespace Vairas.Authentication.Tests.Security;

/// <summary>
/// An assistant request exchanges several workload tokens. Ten people using the assistant at once must not be refused
/// because the memory-hard password hash allows only two concurrent verifications.
/// </summary>
[TestFixture, Category("Unit")]
public sealed class WorkloadSecretTests
{
    private const string Secret = "synthetic-workload-secret-0123456789abcdef";

    [Test]
    public void Many_concurrent_token_requests_of_one_workload_are_all_verified()
    {
        using var hasher = new PasswordHasher();
        var hash = hasher.Hash(Secret);
        var results = new bool[40];
        var errors = new List<Exception>();
        Parallel.For(0, results.Length, new ParallelOptions { MaxDegreeOfParallelism = 20 }, i =>
        {
            try
            {
                results[i] = hasher.VerifyWorkload("mcp-server", hash, Secret);
            }
            catch (Exception e)
            {
                lock (errors)
                {
                    errors.Add(e);
                }
            }
        });
        Assert.That(errors, Is.Empty);
        Assert.That(results, Is.All.True);
    }

    [Test]
    public void Different_workloads_verified_at_the_same_moment_wait_for_a_slot()
    {
        using var hasher = new PasswordHasher();
        var hash = hasher.Hash(Secret);
        var results = new bool[9];
        using var start = new Barrier(results.Length);
        var threads = Enumerable
            .Range(0, results.Length)
            .Select(i => new Thread(() =>
            {
                start.SignalAndWait();
                try
                {
                    results[i] = hasher.VerifyWorkload("workload-" + i, hash, Secret);
                }
                catch (TooManyRequestsException)
                {
                    // The entry stays false and fails the assertion below.
                }
            }))
            .ToArray();
        foreach (var thread in threads)
        {
            thread.Start();
        }

        foreach (var thread in threads)
        {
            thread.Join();
        }

        Assert.That(results, Is.All.True);
    }

    [Test]
    public void A_wrong_secret_is_never_remembered_and_a_remembered_one_is_bound_to_client_and_hash()
    {
        using var hasher = new PasswordHasher();
        var hash = hasher.Hash(Secret);
        Assert.That(hasher.VerifyWorkload("mcp-server", hash, "wrong-secret"), Is.False);
        Assert.That(hasher.VerifyWorkload("mcp-server", hash, "wrong-secret"), Is.False);
        Assert.That(hasher.VerifyWorkload("mcp-server", hash, Secret), Is.True);
        // After a correct verification a wrong secret is still refused.
        Assert.That(hasher.VerifyWorkload("mcp-server", hash, "wrong-secret"), Is.False);
        Assert.That(hasher.VerifyWorkload("mcp-server", hash, Secret + "x"), Is.False);
        // Another client with another stored hash gains nothing from the first client's memory.
        var other = hasher.Hash("another-workload-secret-fedcba9876543210");
        Assert.That(hasher.VerifyWorkload("chat-backend", other, Secret), Is.False);
        // A rotated hash for the same client is verified in full again.
        var rotated = hasher.Hash("rotated-workload-secret-00112233445566");
        Assert.That(hasher.VerifyWorkload("mcp-server", rotated, Secret), Is.False);
        Assert.That(hasher.VerifyWorkload("mcp-server", rotated, "rotated-workload-secret-00112233445566"), Is.True);
    }

    [Test]
    public void A_persons_password_is_still_limited_to_the_hashing_slots()
    {
        // The relief is for workload secrets only: concurrent password verifications beyond the slots are refused.
        using var hasher = new PasswordHasher();
        var hash = hasher.Hash(Secret);
        var refused = 0;
        Parallel.For(0, 24, new ParallelOptions { MaxDegreeOfParallelism = 24 }, _ =>
        {
            try
            {
                hasher.Verify(hash, Secret);
            }
            catch (TooManyRequestsException)
            {
                Interlocked.Increment(ref refused);
            }
        });
        Assert.That(refused, Is.GreaterThan(0));
    }
}
