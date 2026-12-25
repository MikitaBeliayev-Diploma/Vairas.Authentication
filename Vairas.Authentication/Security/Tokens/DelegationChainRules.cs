namespace Vairas.Authentication.Security.Tokens;

/// <summary>
/// What each link of a delegation chain may ask for. The chain has two links: the assistant backend exchanges the
/// user's token for one addressed to the MCP server, and the MCP server exchanges that one for a token addressed
/// to the service that owns the data. Every check here refuses the exchange by throwing.
/// </summary>
internal static class DelegationChainRules
{
    private static readonly string[] LessonActionKinds = ["Booking", "Rescheduling"];
    private const int DigestLength = 64;

    /// <summary>
    /// The first link starts from a plain user token. To execute a confirmed action it must present the exact
    /// action, bound to the same user, session and school as the token and the request.
    /// </summary>
    /// <returns>The action the new token will be bound to; null for a read or preview delegation.</returns>
    public static LessonActionBinding? CheckFirstLink(
        SubjectToken subject,
        ExchangeTokenCommand command,
        Guid schoolId,
        bool execution
    )
    {
        // A token that already carries a delegation cannot start a new chain.
        if (ReadPreviewDelegation.Marked(subject.Principal))
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidGrant);
        }

        if (!execution)
        {
            return null;
        }

        var binding = DeserializeBinding(command.LessonAction);
        if (
            binding is null
            || !LessonActionKinds.Contains(binding.Kind, StringComparer.Ordinal)
            || binding.IdentityId != subject.IdentityId
            || binding.SessionId != subject.SessionId
            || binding.SchoolId != schoolId
            || LessonActions.Scope(binding.Kind) != command.Scope
            || new[] { binding.ConversationId, binding.PreviewId, binding.OperationId, binding.UserId }.Contains(
                Guid.Empty
            )
            || !IsDigest(binding.ActionDigest)
            || !IsDigest(binding.CommandDigest)
        )
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidGrant);
        }

        return binding;
    }

    /// <summary>
    /// The second link starts from the first link's token and can only narrow it: the same school, no scope the
    /// parent did not have, and only scopes the target service serves. A confirmed action goes to Scheduling only
    /// and keeps the binding it already carries.
    /// </summary>
    /// <returns>The action the new token stays bound to; null for a read or preview delegation.</returns>
    public static LessonActionBinding? CheckSecondLink(
        SubjectToken subject,
        ExchangeTokenCommand command,
        Guid schoolId,
        string[] scopes,
        string owner,
        bool execution
    )
    {
        var singleAudience = subject.Token.Audiences.Count() == 1;
        if (execution)
        {
            var binding = Parse(() => LessonActions.Parse(subject.Principal, 1));
            if (
                owner != SecurityConstants.SchedulingOwner
                || !singleAudience
                || binding.SchoolId != schoolId
                || LessonActions.Scope(binding.Kind) != command.Scope
                || command.LessonAction is not null
            )
            {
                throw new TokenExchangeException(TokenExchangeError.InvalidScope);
            }

            return binding;
        }

        var parent = Parse(() => ReadPreviewDelegation.Parse(subject.Principal, 1));
        if (
            !singleAudience
            || parent.School != schoolId
            || scopes.Except(parent.Scopes, StringComparer.Ordinal).Any()
            || scopes.Except(ReadPreviewDelegation.ResourceScopes(owner), StringComparer.Ordinal).Any()
        )
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidScope);
        }

        return null;
    }

    private static LessonActionBinding? DeserializeBinding(string? lessonAction)
    {
        try
        {
            return JsonSerializer.Deserialize<LessonActionBinding>(lessonAction ?? "", LessonActions.Json);
        }
        catch (JsonException exception)
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidGrant, exception);
        }
    }

    /// <summary>Reads the delegation claims of the parent token; a token without a well-formed chain is refused.</summary>
    private static T Parse<T>(Func<T> read)
    {
        try
        {
            return read();
        }
        catch (Exception exception)
            when (exception is InvalidOperationException or JsonException or FormatException or KeyNotFoundException)
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidGrant, exception);
        }
    }

    private static bool IsDigest(string? value)
    {
        return value is { Length: DigestLength } && value.All(char.IsAsciiHexDigitLower);
    }
}
