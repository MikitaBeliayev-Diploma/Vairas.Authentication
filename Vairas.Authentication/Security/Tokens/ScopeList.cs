namespace Vairas.Authentication.Security.Tokens;

public static class ScopeList
{
    /// <summary>The scopes of a space-separated list, without repetitions, in a stable order.</summary>
    public static string[] Parse(string scope)
    {
        return scope
            .Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToArray();
    }
}
