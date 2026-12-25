using Microsoft.AspNetCore.Mvc;
using Vairas.Authentication.Middleware;

namespace Vairas.Authentication.Configuration;

public static class ConfigureExceptionHandling
{
    public static IServiceCollection AddExceptionHandling(this IServiceCollection services)
    {
        services.Configure<ApiBehaviorOptions>(options =>
            options.InvalidModelStateResponseFactory = context =>
            {
                // Do not reflect credential values or serializer exception text in validation responses.
                var problem = new ProblemDetails
                {
                    Status = 400,
                    Title = "The request is invalid.",
                    Instance = context.HttpContext.Request.Path,
                };
                problem.Extensions["code"] = "VALIDATION_FAILED";
                problem.Extensions["correlationId"] = CorrelationMiddleware.GetId(context.HttpContext);
                return new BadRequestObjectResult(problem) { ContentTypes = { "application/problem+json" } };
            }
        );
        services.AddProblemDetails();
        services.AddExceptionHandler<ApiExceptionHandler>();
        return services;
    }
}
