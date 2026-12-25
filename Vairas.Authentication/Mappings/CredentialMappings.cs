namespace Vairas.Authentication.Mappings;

public static class CredentialMappings
{
    public static RegisterCommand ToRegisterCommand(this CredentialsRequest request)
    {
        return new(request.Email, request.Password);
    }

    public static LoginCommand ToLoginCommand(this CredentialsRequest request)
    {
        return new(request.Email, request.Password);
    }
}
