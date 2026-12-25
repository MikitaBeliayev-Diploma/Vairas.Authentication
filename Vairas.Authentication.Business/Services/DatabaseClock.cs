namespace Vairas.Authentication.Business.Services;

public static class DatabaseClock
{
    /// <summary>
    /// The current time as PostgreSQL will store it. The database keeps microseconds, so the last digit of the .NET
    /// ticks is dropped: a time written and read back then compares equal to the one kept in memory.
    /// </summary>
    public static DateTimeOffset GetDatabaseNow(this TimeProvider clock)
    {
        var now = clock.GetUtcNow();
        return now.AddTicks(-(now.Ticks % 10));
    }
}
