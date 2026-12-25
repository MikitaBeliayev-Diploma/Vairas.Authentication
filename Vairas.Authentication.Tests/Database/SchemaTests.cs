namespace Vairas.Authentication.Tests.Database;

[TestFixture, Category("Integration"), NonParallelizable]
public sealed class SchemaTests : IntegrationTestBase
{
    [Test]
    public async Task MigrationsPreserveCanonicalSchemaAndCanBeRepeated()
    {
        await using var db = Env.OwnerDb();
        await db.Database.MigrateAsync();
        Assert.That(db.Database.HasPendingModelChanges(), Is.False);
        Assert.That((await db.Database.GetAppliedMigrationsAsync()).Count(), Is.EqualTo(3));
        var rotation = await db
            .Database.SqlQueryRaw<string>(
                "SELECT p.oid::regprocedure::text AS \"Value\" FROM pg_proc p WHERE p.proname='auth_rotate_refresh'"
            )
            .ToListAsync();
        Assert.That(
            rotation,
            Is.EqualTo(new[] { "auth_rotate_refresh(text,uuid,text,uuid,timestamp with time zone)" })
        );
        var count = await db
            .Database.SqlQueryRaw<int>(
                "SELECT count(*)::integer AS \"Value\" FROM information_schema.columns WHERE table_schema='public' AND table_name IN ('identity','password_credential','external_identity','auth_session','refresh_token','account_challenge','oidc_request','security_event')"
            )
            .SingleAsync();
        Assert.That(count, Is.EqualTo(59));
    }

    // Enumerations are stored as their names: the check constraints of the schema and the SQL of the refresh
    // rotation compare these texts.
    [Test]
    public async Task EnumerationsAreStoredAsTheirNames()
    {
        var (_, pair) = await Env.UserAsync();
        await using var db = Env.OwnerDb();
        var values = await db
            .Database.SqlQuery<string>(
                $"""
                SELECT i.security_state || '/' || s.auth_method || '/' || c.purpose || '/' || d.status AS "Value"
                FROM identity i
                JOIN auth_session s ON s.identity_id = i.identity_id
                JOIN account_challenge c ON c.identity_id = i.identity_id
                JOIN challenge_delivery d ON d.challenge_id = c.challenge_id
                WHERE i.identity_id = {pair.IdentityId}
                """
            )
            .SingleAsync();
        Assert.That(values, Is.EqualTo("Enabled/Password/VerifyEmail/Pending"));
    }
}
