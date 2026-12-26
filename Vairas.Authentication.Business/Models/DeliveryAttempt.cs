namespace Vairas.Authentication.Business.Models;

public sealed record DeliveryAttempt(DeliveryOutcome Outcome, string? ErrorCode = null);
