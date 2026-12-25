namespace Vairas.Authentication.Mappings;

public static class TokenMappings
{
    public static ExchangeTokenCommand ToExchangeCommand(this WorkloadTokenRequest request)
    {
        return new(
            request.ClientId,
            request.ClientSecret,
            request.SubjectToken,
            request.SubjectTokenType,
            request.RequestedTokenType,
            request.Resource,
            request.Scope,
            request.SchoolId,
            request.LessonAction
        );
    }

    public static WorkloadTokenResponse ToResponse(this IssuedToken token)
    {
        return new(token.AccessToken, token.TokenType, token.ExpiresIn, token.Scope, token.IssuedTokenType);
    }
}
