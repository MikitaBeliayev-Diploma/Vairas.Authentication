if (StartupCommands.TryRun(args))
{
    return;
}

var builder = WebApplication.CreateBuilder(args);
builder.Logging.AddJsonLogging();

// A missing or blank connection string stops the service at startup, not at the first query.
var connectionString = builder.Configuration.GetConnectionString(ConfigurationConstants.ConnectionStringName);
if (string.IsNullOrWhiteSpace(connectionString))
{
    throw new InvalidOperationException(
        $"Connection string '{ConfigurationConstants.ConnectionStringName}' is not configured."
    );
}

builder.Services.AddBusiness().AddPersistence(connectionString).AddApi(builder.Configuration);

var app = builder.Build();

// Fail fast: the signing keys are loaded and verified before the first request.
_ = app.Services.GetRequiredService<SigningKeys>();

app.UseForwardedHeaders();
app.UseMiddleware<CorrelationMiddleware>();
app.UseExceptionHandler();
app.UseStatusCodePages(context =>
    context.HttpContext.WriteProblemAsync(
        context.HttpContext.Response.StatusCode,
        ApiErrorCodes.HttpError,
        ApiConstants.RequestNotProcessedTitle
    )
);
app.UseRouting();
app.UseCors();
app.UseMiddleware<RequestGuardMiddleware>();
app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();
app.MapControllers();
app.MapOpenApiDocument();
app.MapServiceHealthChecks();
app.Run();

public partial class Program;
