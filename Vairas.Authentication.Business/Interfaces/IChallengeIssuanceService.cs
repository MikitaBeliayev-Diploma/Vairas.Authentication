namespace Vairas.Authentication.Business.Interfaces;

public interface IChallengeIssuanceService
{
    /// <summary>
    /// Replaces the open challenge of this purpose with a new one and queues its letter. Runs inside the caller's
    /// transaction.
    /// </summary>
    Task IssueAsync(Identity identity, ChallengePurpose purpose, DateTimeOffset now, CancellationToken ct);
}
