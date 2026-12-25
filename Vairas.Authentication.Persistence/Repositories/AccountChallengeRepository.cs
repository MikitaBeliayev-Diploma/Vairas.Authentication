namespace Vairas.Authentication.Persistence.Repositories;

public sealed class AccountChallengeRepository(AuthDbContext db) : IAccountChallengeRepository
{
    public Task<AccountChallenge?> FindBySecretDigestAsync(string secretDigest, CancellationToken ct)
    {
        return db.Challenges.SingleOrDefaultAsync(x => x.SecretDigest == secretDigest, ct);
    }

    public Task<List<AccountChallenge>> FindOpenAsync(Guid identityId, ChallengePurpose purpose, CancellationToken ct)
    {
        return db
            .Challenges.Where(x =>
                x.IdentityId == identityId && x.Purpose == purpose && x.ConsumedAt == null && x.InvalidatedAt == null
            )
            .ToListAsync(ct);
    }

    public Task<List<ChallengeDelivery>> FindDeliveriesAsync(Guid challengeId, CancellationToken ct)
    {
        return db.Deliveries.Where(x => x.ChallengeId == challengeId).ToListAsync(ct);
    }

    public void Add(AccountChallenge challenge)
    {
        db.Challenges.Add(challenge);
    }

    public void Add(ChallengeDelivery delivery)
    {
        db.Deliveries.Add(delivery);
    }
}
