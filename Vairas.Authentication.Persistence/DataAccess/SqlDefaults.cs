namespace Vairas.Authentication.Persistence.DataAccess;

internal static class SqlDefaults
{
    /// <summary>The wall-clock time of the statement, not of the start of its transaction.</summary>
    public const string CurrentTime = "clock_timestamp()";
}
