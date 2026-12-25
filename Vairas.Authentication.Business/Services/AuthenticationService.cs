namespace Vairas.Authentication.Business.Services;

/// <summary>Registration, password sign-in and the life of a session: refresh, validation and revocation.</summary>
public sealed class AuthenticationService(
    IUnitOfWork unitOfWork,
    IIdentityRepository identities,
    ISessionRepository sessions,
    IAuthOperationRepository operations,
    ISecurityEventRepository events,
    IChallengeIssuanceService challengeIssuance,
    ISessionLifecycleService sessionLifecycle,
    IPasswordHasher passwords,
    IAccountThrottle throttle,
    TimeProvider clock
) : IAuthenticationService
{
    public async Task RegisterAsync(RegisterCommand command, AuditContext audit, CancellationToken ct)
    {
        var email = CredentialValidator.NormalizeEmail(command.Email);
        CredentialValidator.ValidatePassword(command.Password, creating: true);
        throttle.Check(email, ThrottledOperations.Registration);
        var passwordHash = passwords.Hash(command.Password);

        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        await unitOfWork.LockAsync(LockKeys.Email(email), ct);
        // A repeated registration is accepted silently: it must neither reveal that the address is taken nor
        // replace the existing password.
        if (await identities.FindByLoginEmailAsync(email, ct) is null)
        {
            var now = clock.GetDatabaseNow();
            var identity = new Identity
            {
                IdentityId = Guid.NewGuid(),
                LoginEmail = email,
                CreatedAt = now,
            };
            identities.Add(identity);
            identities.Add(
                new PasswordCredential
                {
                    IdentityId = identity.IdentityId,
                    PasswordHash = passwordHash,
                    ChangedAt = now,
                }
            );
            await challengeIssuance.IssueAsync(identity, ChallengePurpose.VerifyEmail, now, ct);
            events.Add(
                audit.ToSecurityEvent(
                    SecurityEventTypes.Registered,
                    SecurityOutcomes.Accepted,
                    now,
                    identity.IdentityId
                )
            );
        }

        await unitOfWork.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
    }

    public async Task<TokenPairDto> LoginAsync(LoginCommand command, AuditContext audit, CancellationToken ct)
    {
        var email = CredentialValidator.NormalizeEmail(command.Email);
        CredentialValidator.ValidatePassword(command.Password, creating: false);
        throttle.Check(email, ThrottledOperations.Login);

        // The password is checked between two transactions: hashing is slow and must not hold a database lock.
        var snapshot = await ReadLoginSnapshotAsync(email, ct);
        var passwordMatches = VerifyPassword(snapshot.PasswordHash, command.Password);

        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        var now = clock.GetDatabaseNow();
        var identity = await FindLockedIdentityAsync(snapshot.IdentityId, ct);
        var admitted =
            passwordMatches
            && identity is { IsEnabled: true, HasVerifiedEmail: true }
            && identity.CredentialRevision == snapshot.CredentialRevision;
        if (!admitted)
        {
            // The refused attempt is recorded and committed before the caller learns about it.
            events.Add(
                audit.ToSecurityEvent(SecurityEventTypes.Login, SecurityOutcomes.Denied, now, identity?.IdentityId)
            );
            await unitOfWork.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            throw new UnauthorizedException();
        }

        var tokens = sessionLifecycle.Open(identity!, AuthMethod.Password, audit, now);
        await unitOfWork.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return tokens;
    }

    public async Task<TokenPairDto> RefreshAsync(
        RefreshSessionCommand command,
        AuditContext audit,
        CancellationToken ct
    )
    {
        CredentialValidator.ValidateSecret(command.RefreshToken);
        var successorSecret = OpaqueSecret.Generate();

        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        var now = clock.GetDatabaseNow();
        var rotation = await sessions.RotateRefreshTokenAsync(
            OpaqueSecret.Digest(command.RefreshToken),
            Guid.NewGuid(),
            OpaqueSecret.Digest(successorSecret),
            audit.CorrelationId,
            now,
            ct
        );
        var session = rotation.IsRotated ? await sessions.FindByIdAsync(rotation.SessionId!.Value, ct) : null;
        if (session is null)
        {
            // For a replayed token the database function has revoked the session and written the audit event.
            // That must be committed before the caller is refused.
            await transaction.CommitAsync(ct);
            throw new UnauthorizedException();
        }

        var tokens = sessionLifecycle.IssueTokens(session, successorSecret, now);
        await transaction.CommitAsync(ct);
        return tokens;
    }

    public async Task<SessionValidationDto> ValidateSessionAsync(ValidateSessionCommand command, CancellationToken ct)
    {
        if (command.IdentityId == Guid.Empty || command.SessionId == Guid.Empty)
        {
            throw new BadRequestException();
        }

        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        var identity = await identities.FindByIdAsync(command.IdentityId, ct);
        var session = await sessions.FindByIdAsync(command.SessionId, ct);
        var now = clock.GetDatabaseNow();
        var active = AuthSession.IsActive(identity, session, now);
        // The caller may rely on the answer for a short time, but never beyond the end of the session.
        var admissionEnds = now.Add(AuthLifetimes.Admission);
        var validUntil = active && session!.ExpiresAt < admissionEnds ? session.ExpiresAt : admissionEnds;
        return new(active, command.IdentityId, command.SessionId, validUntil);
    }

    public async Task<SessionRevocationDto> RevokeSessionAsync(
        RevokeSessionCommand command,
        UserActor actor,
        AuditContext audit,
        CancellationToken ct
    )
    {
        if (command.SessionId == Guid.Empty || command.OperationId == Guid.Empty)
        {
            throw new BadRequestException();
        }

        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        await unitOfWork.LockAsync(LockKeys.Operation(command.OperationId), ct);
        await unitOfWork.LockIdentityAsync(actor.IdentityId, ct);
        var recorded = await operations.FindByIdAsync(command.OperationId, ct);
        var fingerprint = OperationFingerprint.ForRevocation(actor.IdentityId, command.SessionId);
        var identity = await identities.FindByIdAsync(actor.IdentityId, ct);
        var callerSession = await sessions.FindByIdAsync(actor.SessionId, ct);
        var now = clock.GetDatabaseNow();

        // The order of the checks decides which error a caller sees: a reused key first, then admission of the
        // caller, then the remembered answer, then the target.
        if (recorded is not null && recorded.Fingerprint != fingerprint)
        {
            throw new ConflictException();
        }

        if (
            !AuthSession.IsActive(identity, callerSession, now)
            && !IsReplayOfOwnLogout(recorded, identity, callerSession, actor, now)
        )
        {
            throw new UnauthorizedException();
        }

        if (recorded is not null)
        {
            return recorded.Succeeded
                ? new SessionRevocationDto(command.SessionId)
                : throw new NotFoundException(ErrorMessages.SessionNotFound);
        }

        var target = await sessions.FindByIdAsync(command.SessionId, ct);
        if (target is null || target.IdentityId != actor.IdentityId)
        {
            operations.Add(NewOperation(command, actor, fingerprint, OperationOutcomes.NotFound, now));
            events.Add(
                audit.ToSecurityEvent(
                    SecurityEventTypes.SessionRevocationRejected,
                    SecurityOutcomes.NotFound,
                    now,
                    actor.IdentityId,
                    actor.SessionId
                )
            );
            // The refusal is remembered under the operation ID, so it is committed before the caller is refused.
            await unitOfWork.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            throw new NotFoundException(ErrorMessages.SessionNotFound);
        }

        await sessionLifecycle.RevokeAsync(target, RevocationReason.UserRevoked, now, ct);
        operations.Add(NewOperation(command, actor, fingerprint, OperationOutcomes.Succeeded, now));
        events.Add(
            audit.ToSecurityEvent(
                SecurityEventTypes.SessionRevoked,
                SecurityOutcomes.Succeeded,
                now,
                actor.IdentityId,
                target.SessionId
            )
        );
        await unitOfWork.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return new(command.SessionId);
    }

    private async Task<LoginSnapshot> ReadLoginSnapshotAsync(string email, CancellationToken ct)
    {
        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        var identity = await identities.FindByLoginEmailAsync(email, ct);
        var credential = identity is null ? null : await identities.FindCredentialAsync(identity.IdentityId, ct);
        return new(identity?.IdentityId, identity?.CredentialRevision, credential?.PasswordHash);
    }

    private bool VerifyPassword(string? passwordHash, string password)
    {
        if (passwordHash is null)
        {
            // An unknown address costs the same time as a wrong password.
            passwords.DummyVerify(password);
            return false;
        }

        return passwords.Verify(passwordHash, password);
    }

    private async Task<Identity?> FindLockedIdentityAsync(Guid? identityId, CancellationToken ct)
    {
        if (identityId is null)
        {
            return null;
        }

        await unitOfWork.LockIdentityAsync(identityId.Value, ct);
        return await identities.FindByIdAsync(identityId.Value, ct);
    }

    /// <summary>
    /// A session that logged itself out may ask again with the same key and its still unexpired token, and gets
    /// the saved answer. Nothing else is allowed to a revoked session.
    /// </summary>
    private static bool IsReplayOfOwnLogout(
        AuthOperation? recorded,
        Identity? identity,
        AuthSession? callerSession,
        UserActor actor,
        DateTimeOffset now
    )
    {
        return recorded is not null
            && recorded.IsSelfRevocationOf(actor.SessionId)
            && identity is { IsEnabled: true }
            && callerSession is not null
            && callerSession.IdentityId == actor.IdentityId
            && callerSession.ExpiresAt > now
            && callerSession.RevocationReason == RevocationReason.UserRevoked;
    }

    private static AuthOperation NewOperation(
        RevokeSessionCommand command,
        UserActor actor,
        string fingerprint,
        int outcomeStatus,
        DateTimeOffset now
    )
    {
        return new AuthOperation
        {
            OperationId = command.OperationId,
            IdentityId = actor.IdentityId,
            SourceSessionId = actor.SessionId,
            TargetSessionId = command.SessionId,
            Fingerprint = fingerprint,
            OutcomeStatus = outcomeStatus,
            RecordedAt = now,
        };
    }
}
