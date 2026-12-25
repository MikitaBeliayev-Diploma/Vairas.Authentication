namespace Vairas.Authentication.Security.Authorization;

/// <summary>The calling workload must hold this scope.</summary>
public sealed record WorkloadScope(string Scope) : IAuthorizationRequirement;
