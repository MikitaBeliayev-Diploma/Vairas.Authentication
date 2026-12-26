namespace Vairas.Authentication.Workers;

/// <summary>Sends the queued letters one at a time. Several instances may run; each letter is leased to one.</summary>
public sealed class ChallengeDeliveryWorker(
    IServiceScopeFactory scopes,
    SmtpOptions options,
    ILogger<ChallengeDeliveryWorker> logger
) : BackgroundService
{
    private static readonly TimeSpan IdleDelay = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan FailureDelay = TimeSpan.FromSeconds(5);
    private static readonly Meter Meter = new(TelemetryConstants.SourceName);
    private static readonly Counter<long> Deliveries = Meter.CreateCounter<long>(TelemetryConstants.DeliveriesCounter);
    private static readonly ActivitySource Activities = new(TelemetryConstants.SourceName);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.WorkerEnabled)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (!await DeliverNextAsync(stoppingToken))
                {
                    await Task.Delay(IdleDelay, stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                logger.LogError(exception, "Challenge worker could not complete its iteration.");
                await Task.Delay(FailureDelay, stoppingToken);
            }
        }
    }

    /// <returns>False when the queue had nothing that is due.</returns>
    private async Task<bool> DeliverNextAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var deliveries = scope.ServiceProvider.GetRequiredService<IChallengeDeliveryService>();
        var delivery = await deliveries.ClaimAsync(ct);
        if (delivery is null)
        {
            return false;
        }

        using var activity = Activities.StartActivity(TelemetryConstants.DeliverChallengeActivity);
        activity?.SetTag(TelemetryConstants.DeliveryIdTag, delivery.DeliveryId);
        var attempt = await deliveries.SendAsync(delivery, ct);
        await deliveries.CompleteAsync(delivery.DeliveryId, delivery.LeaseId, attempt, ct);
        Deliveries.Add(1, new KeyValuePair<string, object?>(TelemetryConstants.StatusTag, attempt.Outcome.ToString()));
        logger.LogInformation(
            "Challenge delivery {DeliveryId} completed with {DeliveryStatus} and {ErrorCode}",
            delivery.DeliveryId,
            attempt.Outcome,
            attempt.ErrorCode
        );
        return true;
    }
}
