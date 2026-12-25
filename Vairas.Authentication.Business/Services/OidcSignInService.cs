namespace Vairas.Authentication.Business.Services;

/// <summary>Signing in with an account at an external OpenID Connect provider, and linking one to an identity.</summary>
public sealed class OidcSignInService(
    IUnitOfWork unitOfWork,
    IIdentityRepository identities,
    ISessionRepository sessions,
    IOidcRequestRepository requests,
    ISessionLifecycleService sessionLifecycle,
    IOidcProvider provider,
    ISecretProtector protection,
    TimeProvider clock
) : IOidcSignInService
{
    private const int MaxCodeLength = 4096;

    public async Task<OidcStartDto> BeginAsync(BeginOidcCommand command, UserActor? actor, CancellationToken ct)
    {
        CredentialValidator.ValidateSecret(command.BrowserSecret);
        provider.Validate(command.Issuer, command.RedirectUri);
        var linking = command.Purpose == OidcPurpose.Link;
        if (linking && actor is null)
        {
            throw new UnauthorizedException();
        }

        var state = OpaqueSecret.Generate();
        var nonce = OpaqueSecret.Generate();
        var verifier = OpaqueSecret.Generate();
        var authorizationUrl = await provider.AuthorizationUrlAsync(
            command.Issuer,
            command.RedirectUri,
            state,
            nonce,
            verifier,
            ct
        );

        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        var now = clock.GetDatabaseNow();
        if (linking)
        {
            await unitOfWork.LockIdentityAsync(actor!.IdentityId, ct);
            var identity = await identities.FindByIdAsync(actor.IdentityId, ct);
            var session = await sessions.FindByIdAsync(actor.SessionId, ct);
            if (!AuthSession.IsActive(identity, session, now))
            {
                throw new UnauthorizedException();
            }
        }

        var secrets = JsonSerializer.Serialize(new OidcSecrets(verifier, nonce));
        requests.Add(
            new OidcRequest
            {
                RequestId = Guid.NewGuid(),
                Purpose = command.Purpose,
                Issuer = command.Issuer,
                StateDigest = OpaqueSecret.Digest(state),
                BrowserDigest = OpaqueSecret.Digest(command.BrowserSecret),
                NonceDigest = OpaqueSecret.Digest(nonce),
                PkceVerifierCiphertext = protection.Protect(ProtectionPurposes.Oidc, secrets),
                RedirectUri = command.RedirectUri,
                LinkIdentityId = linking ? actor!.IdentityId : null,
                LinkSessionId = linking ? actor!.SessionId : null,
                CreatedAt = now,
                ExpiresAt = now.Add(AuthLifetimes.OidcRequest),
            }
        );
        await unitOfWork.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return new(authorizationUrl, state);
    }

    public async Task<TokenPairDto> CompleteAsync(CompleteOidcCommand command, AuditContext audit, CancellationToken ct)
    {
        CredentialValidator.ValidateSecret(command.State);
        CredentialValidator.ValidateSecret(command.BrowserSecret);
        if (string.IsNullOrWhiteSpace(command.Code) || command.Code.Length > MaxCodeLength)
        {
            throw new BadRequestException();
        }

        // The request is consumed before the provider is called: after a lost or failed exchange the person starts
        // again, the authorization code is never tried twice.
        var request = await ClaimRequestAsync(command, ct);
        var secrets = JsonSerializer.Deserialize<OidcSecrets>(
            protection.Unprotect(ProtectionPurposes.Oidc, request.PkceVerifierCiphertext)
        )!;
        if (!OpaqueSecret.DigestsEqual(request.NonceDigest, OpaqueSecret.Digest(secrets.Nonce)))
        {
            throw new UnauthorizedException();
        }

        provider.Validate(request.Issuer, request.RedirectUri);
        var subject = await provider.ExchangeAsync(request.Issuer, request.RedirectUri, command.Code, secrets, ct);
        if (
            subject.Issuer != request.Issuer
            || string.IsNullOrEmpty(subject.Subject)
            || subject.Subject.Length > ExternalIdentityMetadata.SubjectMaxLength
        )
        {
            throw new UnauthorizedException();
        }

        return await SignInAsync(request, subject, audit, ct);
    }

    /// <summary>The returned request is a snapshot: its transaction is over and it must not be changed any more.</summary>
    private async Task<OidcRequest> ClaimRequestAsync(CompleteOidcCommand command, CancellationToken ct)
    {
        var stateDigest = OpaqueSecret.Digest(command.State);

        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        await unitOfWork.LockAsync(LockKeys.OidcRequest(stateDigest), ct);
        var request = await requests.FindByStateDigestAsync(stateDigest, ct);
        var now = clock.GetDatabaseNow();
        if (
            request is null
            || !request.IsClaimable(now)
            || !OpaqueSecret.DigestsEqual(request.BrowserDigest, OpaqueSecret.Digest(command.BrowserSecret))
        )
        {
            throw new UnauthorizedException();
        }

        request.Consume(now);
        await unitOfWork.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return request;
    }

    private async Task<TokenPairDto> SignInAsync(
        OidcRequest request,
        ExternalSubject subject,
        AuditContext audit,
        CancellationToken ct
    )
    {
        await using var transaction = await unitOfWork.BeginTransactionAsync(ct);
        await unitOfWork.LockAsync(LockKeys.ExternalSubject(subject.Issuer, subject.Subject), ct);
        var external = await identities.FindExternalAsync(subject.Issuer, subject.Subject, ct);
        var now = clock.GetDatabaseNow();

        Identity identity;
        if (request.Purpose == OidcPurpose.Link)
        {
            identity = await FindLinkTargetAsync(request, external, now, ct);
        }
        else if (external is not null)
        {
            identity = await FindLinkedIdentityAsync(external, ct);
        }
        else
        {
            // The address the provider reports is never used: it neither binds to an existing identity nor becomes
            // a trusted login address.
            identity = new Identity { IdentityId = Guid.NewGuid(), CreatedAt = now };
            identities.Add(identity);
        }

        if (external is null)
        {
            identities.Add(
                new ExternalIdentity
                {
                    ExternalIdentityId = Guid.NewGuid(),
                    IdentityId = identity.IdentityId,
                    Issuer = subject.Issuer,
                    Subject = subject.Subject,
                    LinkedAt = now,
                }
            );
        }

        var tokens = sessionLifecycle.Open(identity, AuthMethod.Oidc, audit, now);
        await unitOfWork.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return tokens;
    }

    /// <summary>
    /// Linking is allowed only while the session that started it is still active, and an external account that
    /// already signs in as someone else cannot be taken over.
    /// </summary>
    private async Task<Identity> FindLinkTargetAsync(
        OidcRequest request,
        ExternalIdentity? external,
        DateTimeOffset now,
        CancellationToken ct
    )
    {
        await unitOfWork.LockIdentityAsync(request.LinkIdentityId!.Value, ct);
        var identity = await identities.FindByIdAsync(request.LinkIdentityId.Value, ct);
        var session = await sessions.FindByIdAsync(request.LinkSessionId!.Value, ct);
        if (!AuthSession.IsActive(identity, session, now))
        {
            throw new UnauthorizedException();
        }

        if (external is not null && external.IdentityId != identity!.IdentityId)
        {
            throw new ConflictException();
        }

        return identity!;
    }

    private async Task<Identity> FindLinkedIdentityAsync(ExternalIdentity external, CancellationToken ct)
    {
        await unitOfWork.LockIdentityAsync(external.IdentityId, ct);
        var identity = await identities.FindByIdAsync(external.IdentityId, ct);
        return identity is { IsEnabled: true } ? identity : throw new UnauthorizedException();
    }
}
