namespace Vairas.Authentication.Mappings;

public static class SessionMappings
{
    public static RefreshSessionCommand ToCommand(this RefreshRequest request)
    {
        return new(request.RefreshToken);
    }

    public static ValidateSessionCommand ToCommand(this SessionValidationRequest request)
    {
        return new(request.IdentityId, request.SessionId);
    }

    public static TokenPairResponse ToResponse(this TokenPairDto dto)
    {
        return new(dto.AccessToken, dto.RefreshToken, dto.TokenType, dto.ExpiresIn, dto.IdentityId, dto.SessionId);
    }

    public static SessionValidationResponse ToResponse(this SessionValidationDto dto)
    {
        return new(dto.Active, dto.IdentityId, dto.SessionId, dto.ValidUntil);
    }

    public static SessionRevocationResponse ToResponse(this SessionRevocationDto dto)
    {
        return new(dto.SessionId);
    }
}
