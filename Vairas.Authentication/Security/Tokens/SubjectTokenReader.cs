namespace Vairas.Authentication.Security.Tokens;

/// <summary>Validates the subject token of a token exchange: one of this service's own tokens.</summary>
public sealed class SubjectTokenReader(AuthOptions options, SigningKeys keys, TimeProvider clock)
{
    public SubjectToken Read(string subjectToken, string audience)
    {
        ClaimsPrincipal principal;
        JwtSecurityToken token;
        try
        {
            var handler = new JwtSecurityTokenHandler
            {
                MapInboundClaims = false,
                MaximumTokenSizeInBytes = TokenRequestLimits.SubjectTokenMaxLength,
            };
            principal = handler.ValidateToken(
                subjectToken,
                new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = options.Issuer,
                    ValidateAudience = true,
                    ValidAudience = audience,
                    ValidateIssuerSigningKey = true,
                    IssuerSigningKeys = keys.ValidationKeys,
                    RequireSignedTokens = true,
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                    RequireExpirationTime = true,
                    ValidateLifetime = true,
                    ClockSkew = TimeSpan.Zero,
                    LifetimeValidator = (notBefore, expires, _, _) => IsWithinLifetime(notBefore, expires),
                },
                out var validated
            );
            token = (JwtSecurityToken)validated;
        }
        catch (Exception exception) when (exception is SecurityTokenException or ArgumentException)
        {
            throw new TokenExchangeException(TokenExchangeError.InvalidGrant, exception);
        }

        return new(
            principal,
            token,
            ReadId(principal, SecurityConstants.SubjectClaim),
            ReadId(principal, SecurityConstants.SessionIdClaim)
        );
    }

    /// <summary>
    /// The expiry is strict. The start is not: a token issued a moment ago is accepted even when this clock is a
    /// little behind the issuer's, as it can be between containers that started together.
    /// </summary>
    private bool IsWithinLifetime(DateTime? notBefore, DateTime? expires)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        return expires is { } end
            && end.ToUniversalTime() > now
            && (notBefore is not { } start || start.ToUniversalTime() <= now.Add(SecurityConstants.ClockSkew));
    }

    private static Guid ReadId(ClaimsPrincipal principal, string claimType)
    {
        return
            principal.FindAll(claimType).ToArray() is [var claim]
            && Guid.TryParse(claim.Value, out var id)
            && id != Guid.Empty
            ? id
            : throw new TokenExchangeException(TokenExchangeError.InvalidGrant);
    }
}
