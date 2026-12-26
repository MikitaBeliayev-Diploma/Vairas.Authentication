namespace Vairas.Authentication.Business.Interfaces;

/// <summary>Emailed challenges and the letters queued for them.</summary>
public interface IAccountChallengeRepository
{
    Task<AccountChallenge?> FindBySecretDigestAsync(string secretDigest, CancellationToken ct);
    Task<List<AccountChallenge>> FindOpenAsync(Guid identityId, ChallengePurpose purpose, CancellationToken ct);
    Task<List<ChallengeDelivery>> FindDeliveriesAsync(Guid challengeId, CancellationToken ct);
    void Add(AccountChallenge challenge);
    void Add(ChallengeDelivery delivery);
}
