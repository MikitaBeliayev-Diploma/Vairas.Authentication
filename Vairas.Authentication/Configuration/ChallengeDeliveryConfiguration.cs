namespace Vairas.Authentication.Configuration;

/// <summary>Delivery of emailed challenges over SMTP and its background worker.</summary>
public static class ChallengeDeliveryConfiguration
{
    public static IServiceCollection AddChallengeDelivery(this IServiceCollection services)
    {
        services.AddSingleton<IChallengeSender, SmtpChallengeSender>();
        services.AddHostedService<ChallengeDeliveryWorker>();
        return services;
    }
}
