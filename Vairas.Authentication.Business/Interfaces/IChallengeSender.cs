namespace Vairas.Authentication.Business.Interfaces;

public interface IChallengeSender
{
    Task<DeliveryAttempt> SendAsync(ChallengeMail mail, CancellationToken ct);
}
