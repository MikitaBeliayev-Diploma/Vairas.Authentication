namespace Vairas.Authentication.Mappings;

public static class VerifiedEmailMappings
{
    public static VerifiedEmailResponse ToResponse(this VerifiedEmailDto dto)
    {
        return new(dto.IdentityId, dto.Eligible, dto.Email, dto.Revision, dto.ValidUntil);
    }
}
