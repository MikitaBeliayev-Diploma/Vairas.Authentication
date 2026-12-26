namespace Vairas.Authentication.Configuration;

public static class ExceptionHandlingConfiguration
{
    public static IServiceCollection AddExceptionHandling(this IServiceCollection services)
    {
        services.Configure<ApiBehaviorOptions>(options =>
            options.InvalidModelStateResponseFactory = context =>
            {
                // The model state is left out on purpose: it would repeat credential values and the texts of
                // serializer errors back to the caller.
                var problem = new ProblemDetails
                {
                    Status = StatusCodes.Status400BadRequest,
                    Title = ApiConstants.RequestInvalidTitle,
                    Instance = context.HttpContext.Request.Path,
                };
                problem.Extensions[ApiConstants.ProblemCodeField] = ApiErrorCodes.ValidationFailed;
                problem.Extensions[ApiConstants.ProblemCorrelationIdField] = CorrelationMiddleware.GetId(
                    context.HttpContext
                );
                return new BadRequestObjectResult(problem) { ContentTypes = { ApiConstants.ProblemContentType } };
            }
        );
        services.AddProblemDetails();
        services.AddExceptionHandler<ApiExceptionHandler>();
        return services;
    }
}
