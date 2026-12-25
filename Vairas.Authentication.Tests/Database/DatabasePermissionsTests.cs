namespace Vairas.Authentication.Tests.Database;

[TestFixture, Category("Integration"), NonParallelizable]
public sealed class DatabasePermissionsTests : IntegrationTestBase
{
    [Test]
    public async Task ProvisionedRuntimeHasNoSchemaDatabaseCreateTemporaryOrOwnershipPrivileges()
    {
        await using var connection = new NpgsqlConnection(Env.Database.RuntimeConnection);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(
            """
            SELECT has_schema_privilege('public','CREATE'),
                   has_database_privilege(current_database(),'CREATE'),
                   has_database_privilege(current_database(),'TEMP'),
                   EXISTS (SELECT 1 FROM pg_tables WHERE schemaname='public'
                           AND pg_has_role(current_user,tableowner,'MEMBER'))
            """,
            connection
        );
        await using var reader = await command.ExecuteReaderAsync();
        Assert.That(await reader.ReadAsync(), Is.True);
        for (var index = 0; index < 4; index++)
        {
            Assert.That(reader.GetBoolean(index), Is.False, $"Privilege {index}");
        }

        using var readiness = await Env.Client.GetAsync("/health/ready");
        Assert.That(readiness.StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }

    [Test]
    public async Task GrantsFailClearlyWhenAdministratorSchemaPreparationWasOmitted()
    {
        var sibling = await Env.Database.CreateSiblingDatabaseAsync();
        var grants = await Env.Database.ReadRuntimeGrantsAsync();

        var error = Assert.ThrowsAsync<PostgresException>(() => TestDatabase.ExecuteAsync(sibling.Owner, grants));

        Assert.That(error!.SqlState, Is.EqualTo("P0001"));
        Assert.That(error.MessageText, Does.Contain("prepare-schema.sql"));
    }

    [TestCase("UPDATE security_event SET outcome_code='Tampered'")]
    [TestCase("DELETE FROM identity")]
    [TestCase("TRUNCATE auth_session CASCADE")]
    [TestCase("CREATE TEMP TABLE leaked_secret(x text)")]
    [TestCase("UPDATE auth_operation SET fingerprint=repeat('0',64)")]
    public void RestrictedRuntimeCannotRewriteAuditOrDeleteData(string sql)
    {
        var exception = Assert.ThrowsAsync<PostgresException>(() =>
            TestDatabase.ExecuteAsync(Env.Database.RuntimeConnection, sql)
        );
        Assert.That(exception!.SqlState, Is.EqualTo("42501"));
    }

    // Readiness reads every table, so a lost grant takes the instance out of rotation instead of failing requests.
    [Test]
    public async Task ReadinessFailsWhenTheRuntimeRoleCannotReadATable()
    {
        var owner = Env.Database.OwnerConnection;
        await TestDatabase.ExecuteAsync(owner, $"REVOKE SELECT ON auth_operation FROM {Env.Database.RuntimeRole}");
        try
        {
            using var readiness = await Env.Client.GetAsync("/health/ready");
            Assert.That(readiness.StatusCode, Is.EqualTo(HttpStatusCode.ServiceUnavailable));
        }
        finally
        {
            await TestDatabase.ExecuteAsync(owner, $"GRANT SELECT ON auth_operation TO {Env.Database.RuntimeRole}");
        }

        using var restored = await Env.Client.GetAsync("/health/ready");
        Assert.That(restored.StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }
}
