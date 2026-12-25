namespace Vairas.Authentication.Security.Authorization;

public sealed class WorkloadScopeHandler(IWorkloadTokenService tokens) : AuthorizationHandler<WorkloadScope>
{
    protected override Task HandleRequirementAsync(AuthorizationHandlerContext context, WorkloadScope requirement)
    {
        if (tokens.Allowed(context.User, requirement.Scope))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
