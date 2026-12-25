namespace Vairas.Authentication.Security.Tokens;

/// <summary>
/// RFC 8693 token exchange for the assistant. A workload presents a user's token and gets a short-lived token
/// that lets it act for that user at one service, within one school and only for the listed scopes. The order of
/// the checks is part of the contract: it decides which error a client sees.
/// </summary>
public sealed class TokenExchange(
    AuthOptions options,
    IPasswordHasher passwords,
    SubjectTokenReader subjectTokens,
    TokenService signer,
    IAuthenticationService authentication,
    TimeProvider clock
)
{
    private const int MaxLifetimeSeconds = 60;
    private const int OwnerServiceCount = 5;

    // Scopes that execute an action a person confirmed, as opposed to reading or previewing.
    private static readonly string[] ExecutionScopes = ["mcp.create_lesson_booking", "mcp.reschedule_lesson_booking"];

    public async Task<IssuedToken> IssueAsync(ExchangeTokenCommand command, CancellationToken ct)
    {
        if (!options.Delegation.Enabled)
        {
            throw new TokenExchangeException(TokenExchangeError.UnsupportedGrantType);
        }

        var schoolId = ValidateShape(command);
        AuthenticateClient(command);
        var firstLink = command.ClientId == SecurityConstants.ChatBackendClient;

        var scopes = ScopeList.Parse(command.Scope);
        var execution = scopes.Length == 1 && ExecutionScopes.Contains(scopes[0], StringComparer.Ordinal);
        EnsureScopesRequestable(scopes, execution, command.LessonAction);

        var policy = options.Delegation;
        EnsureConfigured(policy);
        var owner = policy.Resources.SingleOrDefault(resource => resource.Value == command.Resource).Key;
        if (firstLink ? command.Resource != policy.McpResource : owner is null)
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidTarget);
        }

        var subject = subjectTokens.Read(
            command.SubjectToken,
            firstLink ? SecurityConstants.ChatAudience : policy.McpResource
        );
        var binding = firstLink
            ? DelegationChainRules.CheckFirstLink(subject, command, schoolId, execution)
            : DelegationChainRules.CheckSecondLink(subject, command, schoolId, scopes, owner!, execution);

        var session = await authentication.ValidateSessionAsync(new(subject.IdentityId, subject.SessionId), ct);
        if (!session.Active || session.IdentityId != subject.IdentityId || session.SessionId != subject.SessionId)
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidGrant);
        }

        // The new token never outlives its subject token or the validated session.
        var now = clock.GetUtcNow();
        var latestExpiry = new[]
        {
            now.AddSeconds(MaxLifetimeSeconds),
            new DateTimeOffset(subject.Token.ValidTo, TimeSpan.Zero),
            session.ValidUntil,
        }.Min();
        var seconds = (int)Math.Floor((latestExpiry - now).TotalSeconds);
        if (seconds < 1)
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidGrant);
        }

        var scope = string.Join(' ', scopes);
        var accessToken = signer.Sign(
            subject.IdentityId.ToString("D"),
            [firstLink ? command.Resource : SecurityConstants.OwnerAudiencePrefix + owner],
            CreateClaims(subject.SessionId, schoolId, scope, firstLink, execution, binding),
            now,
            DateTimeOffset.FromUnixTimeSeconds(now.ToUnixTimeSeconds() + seconds)
        );
        return new(accessToken, TokenTypes.Bearer, seconds, scope, ReadPreviewDelegation.AccessTokenType);
    }

    /// <returns>The school the delegation is limited to.</returns>
    private static Guid ValidateShape(ExchangeTokenCommand command)
    {
        var requestedTypeAllowed =
            string.IsNullOrEmpty(command.RequestedTokenType)
            || command.RequestedTokenType == ReadPreviewDelegation.AccessTokenType;
        if (
            command.ClientId.Length is < 1 or > TokenRequestLimits.ClientIdMaxLength
            || command.ClientSecret.Length is < 1 or > TokenRequestLimits.ClientSecretMaxLength
            || command.SubjectToken.Length is < 1 or > TokenRequestLimits.SubjectTokenMaxLength
            || command.Resource.Length > TokenRequestLimits.ResourceMaxLength
            || command.Scope.Length > TokenRequestLimits.ScopeMaxLength
            || command.SubjectTokenType != ReadPreviewDelegation.AccessTokenType
            || !requestedTypeAllowed
            || !Guid.TryParse(command.SchoolId, out var schoolId)
            || schoolId == Guid.Empty
        )
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidGrant);
        }

        return schoolId;
    }

    /// <summary>Only the two workloads of the delegation chain may exchange, and only with their secret.</summary>
    private void AuthenticateClient(ExchangeTokenCommand command)
    {
        if (!options.WorkloadClients.TryGetValue(command.ClientId, out var client))
        {
            // An unknown client costs the same time as a wrong secret.
            passwords.DummyVerify(command.ClientSecret);
            throw new UnauthorizedException();
        }

        if (
            !passwords.VerifyWorkload(command.ClientId, client.SecretHash, command.ClientSecret)
            || !client.AllowTokenExchange
        )
        {
            throw new UnauthorizedException();
        }

        if (command.ClientId is not (SecurityConstants.ChatBackendClient or SecurityConstants.McpServerClient))
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidGrant);
        }
    }

    /// <summary>
    /// Execution is one scope on its own and needs its own switch. Anything else is a read or preview delegation:
    /// at least one scope, all from the published list, and no action attached.
    /// </summary>
    private void EnsureScopesRequestable(string[] scopes, bool execution, string? lessonAction)
    {
        var refused = execution
            ? !options.Delegation.ConfirmedLessonActionsEnabled
            : lessonAction is not null
                || scopes.Length == 0
                || scopes.Except(ReadPreviewDelegation.Scopes, StringComparer.Ordinal).Any();
        if (refused)
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidScope);
        }
    }

    /// <summary>
    /// The exchange relies on every owner service and the MCP server having its own HTTPS address. A configuration
    /// that does not say so is the service's fault, not the caller's.
    /// </summary>
    private static void EnsureConfigured(DelegationOptions policy)
    {
        var addresses = policy.Resources.Values.Append(policy.McpResource).ToArray();
        if (
            policy.Resources.Count != OwnerServiceCount
            || !addresses.All(IsPlainHttpsAddress)
            || policy.Resources.Keys.Any(owner => ReadPreviewDelegation.ResourceScopes(owner).Length == 0)
            || addresses.Distinct(StringComparer.Ordinal).Count() != addresses.Length
        )
        {
            throw new ServiceUnavailableException();
        }
    }

    private static bool IsPlainHttpsAddress(string address)
    {
        return Uri.TryCreate(address, UriKind.Absolute, out var uri)
            && uri.Scheme == Uri.UriSchemeHttps
            && uri.UserInfo.Length == 0
            && uri.Query.Length == 0
            && uri.Fragment.Length == 0;
    }

    private static List<Claim> CreateClaims(
        Guid sessionId,
        Guid schoolId,
        string scope,
        bool firstLink,
        bool execution,
        LessonActionBinding? binding
    )
    {
        // The actor claim records who acts for the user, outermost link first (RFC 8693, section 4.1).
        object actor = firstLink
            ? new { sub = SecurityConstants.ChatBackendClient }
            : new { sub = SecurityConstants.McpServerClient, act = new { sub = SecurityConstants.ChatBackendClient } };
        var claims = new List<Claim>
        {
            new(SecurityConstants.SessionIdClaim, sessionId.ToString("D")),
            new(SecurityConstants.SchoolIdClaim, schoolId.ToString("D")),
            new(
                SecurityConstants.DelegationProfileClaim,
                execution ? LessonActions.Profile : ReadPreviewDelegation.Profile
            ),
            new(SecurityConstants.ScopeClaim, scope),
            new(SecurityConstants.ActorClaim, JsonSerializer.Serialize(actor), JsonClaimValueTypes.Json),
        };
        if (binding is not null)
        {
            claims.Add(
                new(
                    LessonActions.Claim,
                    JsonSerializer.Serialize(binding, LessonActions.Json),
                    JsonClaimValueTypes.Json
                )
            );
        }

        return claims;
    }
}
