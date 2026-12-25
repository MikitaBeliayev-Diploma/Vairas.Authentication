namespace Vairas.Authentication.Domain.Constants;

/// <summary>
/// Outcomes remembered for an idempotent operation. The stored values are the HTTP statuses the first attempt was
/// answered with, so a repeated attempt is answered the same way.
/// </summary>
public static class OperationOutcomes
{
    public const int Succeeded = 200;
    public const int NotFound = 404;
}
