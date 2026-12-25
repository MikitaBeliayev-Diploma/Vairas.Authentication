namespace Vairas.Authentication.Constants;

/// <summary>Authentication scheme names, token claims and the workloads that take part in delegation.</summary>
public static class SecurityConstants
{
    public const string UserScheme = "User";
    public const string WorkloadScheme = "Workload";
    public const string BearerScheme = "Bearer";

    public const string SubjectClaim = "sub";
    public const string SessionIdClaim = "sid";
    public const string ScopeClaim = "scope";
    public const string AudienceClaim = "aud";
    public const string TokenIdClaim = "jti";
    public const string IssuedAtClaim = "iat";
    public const string ActorClaim = "act";
    public const string SchoolIdClaim = "school_id";
    public const string DelegationProfileClaim = "vairas_delegation";

    public static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(30);

    public const string ClientCredentialsGrant = "client_credentials";
    public const string ClientSecretPostMethod = "client_secret_post";

    /// <summary>The assistant backend: the first workload in a delegation chain.</summary>
    public const string ChatBackendClient = "chat-backend";

    /// <summary>The MCP server: it passes the delegation on to the service that owns the data.</summary>
    public const string McpServerClient = "mcp-server";
    public const string ChatAudience = "vairas-chat";
    public const string OwnerAudiencePrefix = "vairas-";

    /// <summary>The only owner service that executes confirmed lesson actions.</summary>
    public const string SchedulingOwner = "scheduling";

    public const string DataProtectionApplicationName = "Vairas.Authentication";
    public const string DataProtectionVersion = "v1";
}
