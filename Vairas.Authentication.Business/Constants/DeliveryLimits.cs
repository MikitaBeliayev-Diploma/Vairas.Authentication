namespace Vairas.Authentication.Business.Constants;

public static class DeliveryLimits
{
    /// <summary>How long a worker may hold a letter before its outcome is considered unknown.</summary>
    public static readonly TimeSpan Lease = TimeSpan.FromMinutes(2);

    public const int MaxAttempts = 8;
    public const int MaxBackoffSeconds = 300;
}
