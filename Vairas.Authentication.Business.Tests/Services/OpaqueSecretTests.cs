namespace Vairas.Authentication.Business.Tests.Services;

[TestFixture, Category("Unit")]
public sealed class OpaqueSecretTests
{
    [Test]
    public void GeneratesIndependentOpaqueCredentialsAndStableDigests()
    {
        var a = OpaqueSecret.Generate();
        var b = OpaqueSecret.Generate();
        Assert.That(a.Length, Is.EqualTo(43));
        Assert.That(a, Is.Not.EqualTo(b));
        Assert.DoesNotThrow(() => CredentialValidator.ValidateSecret(a));
        Assert.That(OpaqueSecret.DigestsEqual(OpaqueSecret.Digest(a), OpaqueSecret.Digest(a)), Is.True);
        Assert.That(OpaqueSecret.DigestsEqual(OpaqueSecret.Digest(a), OpaqueSecret.Digest(b)), Is.False);
        Assert.That(OpaqueSecret.DigestsEqual("a", "bb"), Is.False);
    }

    // Stored fingerprints must keep matching: the same request always gives the same text.
    [Test]
    public void RevocationFingerprintIsStableAndBoundToIdentityAndTarget()
    {
        var identity = Guid.Parse("11111111-1111-1111-1111-111111111111");
        var target = Guid.Parse("22222222-2222-2222-2222-222222222222");

        var fingerprint = OperationFingerprint.ForRevocation(identity, target);

        Assert.Multiple(() =>
        {
            Assert.That(
                fingerprint,
                Is.EqualTo(
                    OpaqueSecret.Digest(
                        "v1:RevokeSession:11111111-1111-1111-1111-111111111111:22222222-2222-2222-2222-222222222222"
                    )
                )
            );
            Assert.That(OperationFingerprint.ForRevocation(target, identity), Is.Not.EqualTo(fingerprint));
        });
    }

    // The database stores microseconds; a time kept in memory must compare equal after it is read back.
    [Test]
    public void DatabaseTimeDropsWhatPostgreSqlDoesNotStore()
    {
        var clock = new FakeTimeProvider(new DateTimeOffset(2026, 11, 24, 12, 0, 0, TimeSpan.Zero).AddTicks(1234567));

        Assert.That(clock.GetDatabaseNow().Ticks % 10, Is.Zero);
        Assert.That(clock.GetUtcNow() - clock.GetDatabaseNow(), Is.EqualTo(TimeSpan.FromTicks(7)));
    }
}
