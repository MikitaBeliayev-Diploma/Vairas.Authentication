namespace Vairas.Authentication.Mappings;

public static class OidcMappings
{
    public static BeginOidcCommand ToCommand(this OidcStartRequest request, string browserSecret)
    {
        return new(request.Issuer, request.RedirectUri, ParsePurpose(request.Purpose), browserSecret);
    }

    public static CompleteOidcCommand ToCommand(this OidcCallbackRequest request, string browserSecret)
    {
        return new(request.Code, request.State, browserSecret);
    }

    public static OidcRedirectResponse ToResponse(this OidcStartDto dto)
    {
        return new(dto.AuthorizationUrl);
    }

    /// <summary>Only the exact names are accepted, not numbers or another letter case.</summary>
    private static OidcPurpose ParsePurpose(string purpose)
    {
        return purpose switch
        {
            nameof(OidcPurpose.Login) => OidcPurpose.Login,
            nameof(OidcPurpose.Link) => OidcPurpose.Link,
            _ => throw new BadRequestException(),
        };
    }
}
