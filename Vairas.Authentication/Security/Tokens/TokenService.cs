namespace Vairas.Authentication.Security.Tokens;

/// <summary>Signs the tokens of this service: user access tokens and tokens for other services.</summary>
public sealed class TokenService(AuthOptions options, SigningKeys keys, IPasswordHasher passwords, TimeProvider clock)
    : IUserTokenIssuer,
        IWorkloadTokenService
{
    public const int AccessTokenLifetimeSeconds = 900;

    public int LifetimeSeconds => AccessTokenLifetimeSeconds;

    public string Issue(Guid identityId, Guid sessionId, DateTimeOffset now, DateTimeOffset expiresAt)
    {
        return Sign(
            identityId.ToString("D"),
            options.UserAudiences,
            [new(SecurityConstants.SessionIdClaim, sessionId.ToString("D"))],
            now,
            expiresAt
        );
    }

    public IssuedToken Issue(string grantType, string clientId, string clientSecret, string scope)
    {
        if (
            grantType != SecurityConstants.ClientCredentialsGrant
            || string.IsNullOrWhiteSpace(clientId)
            || clientId.Length > TokenRequestLimits.ClientIdMaxLength
            || string.IsNullOrWhiteSpace(clientSecret)
            || clientSecret.Length > TokenRequestLimits.ClientSecretMaxLength
            || scope.Length > TokenRequestLimits.ScopeMaxLength
        )
        {
            throw new BadRequestException();
        }

        if (!options.WorkloadClients.TryGetValue(clientId, out var client))
        {
            // An unknown client costs the same time as a wrong secret.
            passwords.DummyVerify(clientSecret);
            throw new UnauthorizedException();
        }

        if (!passwords.VerifyWorkload(clientId, client.SecretHash, clientSecret))
        {
            throw new UnauthorizedException();
        }

        var scopes = ScopeList.Parse(scope);
        if (
            scopes.Length == 0
            || scopes.Any(s =>
                !client.Scopes.Contains(s, StringComparer.Ordinal) || !options.ScopeAudiences.ContainsKey(s)
            )
        )
        {
            throw new BadRequestException(ErrorMessages.ScopesNotPermitted);
        }

        var now = clock.GetDatabaseNow();
        var accessToken = Sign(
            clientId,
            scopes.SelectMany(s => options.ScopeAudiences[s]).Distinct(StringComparer.Ordinal),
            [new(SecurityConstants.ScopeClaim, string.Join(' ', scopes))],
            now,
            now.AddSeconds(LifetimeSeconds)
        );
        return new(accessToken, TokenTypes.Bearer, LifetimeSeconds, string.Join(' ', scopes));
    }

    public bool Allowed(ClaimsPrincipal caller, string requiredScope)
    {
        var clientId = caller.FindFirstValue(SecurityConstants.SubjectClaim);
        return clientId is not null
            && options.WorkloadClients.TryGetValue(clientId, out var client)
            && client.Scopes.Contains(requiredScope, StringComparer.Ordinal)
            && caller
                .FindAll(SecurityConstants.ScopeClaim)
                .SelectMany(x => x.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                .Contains(requiredScope, StringComparer.Ordinal);
    }

    internal string Sign(
        string subject,
        IEnumerable<string> audiences,
        IEnumerable<Claim> claims,
        DateTimeOffset now,
        DateTimeOffset expires
    )
    {
        // A token must not outlive the certificate that signs it.
        if (!keys.CanSign(now, expires))
        {
            throw new ServiceUnavailableException();
        }

        var values = claims
            .Concat([
                new Claim(SecurityConstants.SubjectClaim, subject),
                new Claim(SecurityConstants.TokenIdClaim, Guid.NewGuid().ToString("D")),
                new Claim(
                    SecurityConstants.IssuedAtClaim,
                    now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
                    ClaimValueTypes.Integer64
                ),
            ])
            .Concat(audiences.Select(audience => new Claim(SecurityConstants.AudienceClaim, audience)));
        var jwt = new JwtSecurityToken(
            options.Issuer,
            claims: values,
            notBefore: now.UtcDateTime,
            expires: expires.UtcDateTime,
            signingCredentials: keys.Credentials
        );
        return new JwtSecurityTokenHandler().WriteToken(jwt);
    }
}
