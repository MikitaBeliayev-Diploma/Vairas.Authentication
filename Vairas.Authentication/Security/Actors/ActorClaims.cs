namespace Vairas.Authentication.Security.Actors;

public static class ActorClaims
{
    /// <summary>The identity and session of a validated user token; bearer validation guarantees both claims.</summary>
    public static UserActor ReadUserActor(ClaimsPrincipal principal)
    {
        return new(
            Guid.Parse(principal.FindFirstValue(SecurityConstants.SubjectClaim)!),
            Guid.Parse(principal.FindFirstValue(SecurityConstants.SessionIdClaim)!)
        );
    }
}
