namespace Vairas.Authentication.Integrations;

/// <summary>
/// Talks to the configured external OpenID Connect providers. Lives as long as the application: the providers'
/// metadata and signing keys are cached per issuer.
/// </summary>
public sealed class OidcProvider(AuthOptions settings, IHttpClientFactory clients, IHostEnvironment environment)
    : IOidcProvider
{
    private const string OpenIdScope = "openid";
    private const string CodeResponseType = "code";
    private const string AuthorizationCodeGrant = "authorization_code";
    private const string Sha256ChallengeMethod = "S256";

    private readonly ConcurrentDictionary<string, ConfigurationManager<OpenIdConnectConfiguration>> managers = new(
        StringComparer.Ordinal
    );

    // Plain HTTP on the loopback address is accepted outside production, for a provider run on the developer's
    // machine or inside a test.
    private bool AllowLoopbackHttp => !environment.IsProduction();

    public void Validate(string issuer, string redirectUri)
    {
        var provider = FindProvider(issuer);
        if (!provider.RedirectUris.Contains(redirectUri, StringComparer.Ordinal))
        {
            throw new BadRequestException();
        }
    }

    public async Task<string> AuthorizationUrlAsync(
        string issuer,
        string redirectUri,
        string state,
        string nonce,
        string verifier,
        CancellationToken ct
    )
    {
        Validate(issuer, redirectUri);
        var provider = FindProvider(issuer);
        var configuration = await GetConfigurationAsync(provider, ct);
        return QueryHelpers.AddQueryString(
            configuration.AuthorizationEndpoint,
            new Dictionary<string, string?>
            {
                ["client_id"] = provider.ClientId,
                ["response_type"] = CodeResponseType,
                ["scope"] = OpenIdScope,
                ["redirect_uri"] = redirectUri,
                ["state"] = state,
                ["nonce"] = nonce,
                ["code_challenge_method"] = Sha256ChallengeMethod,
                ["code_challenge"] = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
            }
        );
    }

    public async Task<ExternalSubject> ExchangeAsync(
        string issuer,
        string redirectUri,
        string code,
        OidcSecrets secrets,
        CancellationToken ct
    )
    {
        Validate(issuer, redirectUri);
        var provider = FindProvider(issuer);
        var configuration = await GetConfigurationAsync(provider, ct);
        try
        {
            var message = await RedeemCodeAsync(provider, configuration, redirectUri, code, secrets.Verifier, ct);
            var idToken = await ValidateIdTokenAsync(provider, configuration, message.IdToken, ct);
            // Freshness comes from the stored request, which lives ten minutes and is used once, so the nonce
            // needs no timestamp of its own.
            new OpenIdConnectProtocolValidator
            {
                RequireNonce = true,
                RequireTimeStampInNonce = false,
            }.ValidateTokenResponse(
                new()
                {
                    ProtocolMessage = message,
                    ValidatedIdToken = idToken.Token,
                    ClientId = provider.ClientId,
                    Nonce = secrets.Nonce,
                }
            );
            var subject = idToken.Principal.FindFirst(SecurityConstants.SubjectClaim)?.Value;
            if (string.IsNullOrWhiteSpace(subject) || subject.Length > ExternalIdentityMetadata.SubjectMaxLength)
            {
                throw new UnauthorizedException();
            }

            return new(issuer, subject);
        }
        catch (Exception exception)
            when (exception
                    is SecurityTokenException
                        or OpenIdConnectProtocolException
                        or ArgumentException
                        or JsonException
            )
        {
            throw new UnauthorizedException(innerException: exception);
        }
        catch (Exception exception)
            when (exception is HttpRequestException
                || exception is OperationCanceledException && !ct.IsCancellationRequested
            )
        {
            throw new ServiceUnavailableException(innerException: exception);
        }
    }

    private OidcProviderOptions FindProvider(string issuer)
    {
        return settings.OidcProviders.Values.SingleOrDefault(x => x.Issuer == issuer)
            ?? throw new BadRequestException(ErrorMessages.IssuerNotConfigured);
    }

    /// <summary>The provider's metadata, checked: it must name the configured issuer and only allowed addresses.</summary>
    private async Task<OpenIdConnectConfiguration> GetConfigurationAsync(
        OidcProviderOptions provider,
        CancellationToken ct
    )
    {
        try
        {
            var manager = managers.GetOrAdd(provider.Issuer, issuer =>
                new(
                    issuer.TrimEnd('/') + IntegrationConstants.OidcDiscoveryPath,
                    new OpenIdConnectConfigurationRetriever(),
                    new OidcDocumentRetriever(
                        clients.CreateClient(IntegrationConstants.OidcClientName),
                        provider,
                        AllowLoopbackHttp
                    )
                )
            );
            var configuration = await manager.GetConfigurationAsync(ct);
            if (configuration.Issuer != provider.Issuer)
            {
                throw new ServiceUnavailableException();
            }

            OidcEndpointGuard.Check(configuration.AuthorizationEndpoint, provider, AllowLoopbackHttp);
            OidcEndpointGuard.Check(configuration.TokenEndpoint, provider, AllowLoopbackHttp);
            return configuration;
        }
        catch (Exception exception)
            when (exception is HttpRequestException or InvalidOperationException or JsonException
                || exception is OperationCanceledException && !ct.IsCancellationRequested
            )
        {
            throw new ServiceUnavailableException(innerException: exception);
        }
    }

    /// <summary>Exchanges the authorization code for the provider's token response.</summary>
    private async Task<OpenIdConnectMessage> RedeemCodeAsync(
        OidcProviderOptions provider,
        OpenIdConnectConfiguration configuration,
        string redirectUri,
        string code,
        string verifier,
        CancellationToken ct
    )
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = AuthorizationCodeGrant,
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["client_id"] = provider.ClientId,
            ["code_verifier"] = verifier,
        };
        if (!string.IsNullOrEmpty(provider.ClientSecret))
        {
            form["client_secret"] = provider.ClientSecret;
        }

        using var response = await clients
            .CreateClient(IntegrationConstants.OidcClientName)
            .PostAsync(configuration.TokenEndpoint, new FormUrlEncodedContent(form), ct);
        // The provider refused the code or the client: the sign-in is denied, the provider itself works.
        if (response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized)
        {
            throw new UnauthorizedException();
        }

        if (!response.IsSuccessStatusCode)
        {
            throw new ServiceUnavailableException();
        }

        await response.Content.LoadIntoBufferAsync(IntegrationConstants.OidcMaxResponseBytes, ct);
        var message = new OpenIdConnectMessage(await response.Content.ReadAsStringAsync(ct));
        if (string.IsNullOrEmpty(message.IdToken))
        {
            throw new UnauthorizedException();
        }

        return message;
    }

    /// <summary>
    /// Validates the ID token against the provider's keys. When the token was signed with a key that is not in
    /// the cached metadata, the provider has rotated its keys: the metadata is read again and the check repeated.
    /// </summary>
    private async Task<ValidatedIdToken> ValidateIdTokenAsync(
        OidcProviderOptions provider,
        OpenIdConnectConfiguration configuration,
        string idToken,
        CancellationToken ct
    )
    {
        try
        {
            return ValidateIdToken(provider, configuration, idToken);
        }
        catch (SecurityTokenSignatureKeyNotFoundException)
        {
            managers[provider.Issuer].RequestRefresh();
            return ValidateIdToken(provider, await GetConfigurationAsync(provider, ct), idToken);
        }
    }

    private static ValidatedIdToken ValidateIdToken(
        OidcProviderOptions provider,
        OpenIdConnectConfiguration configuration,
        string idToken
    )
    {
        var handler = new JwtSecurityTokenHandler
        {
            MapInboundClaims = false,
            MaximumTokenSizeInBytes = IntegrationConstants.OidcMaxIdTokenBytes,
        };
        var principal = handler.ValidateToken(
            idToken,
            new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = provider.Issuer,
                ValidateAudience = true,
                ValidAudience = provider.ClientId,
                ValidateLifetime = true,
                RequireExpirationTime = true,
                RequireSignedTokens = true,
                ValidateIssuerSigningKey = true,
                IssuerSigningKeys = configuration.SigningKeys,
                ValidAlgorithms = provider.SigningAlgorithms,
                ClockSkew = SecurityConstants.ClockSkew,
            },
            out var validated
        );
        return new(principal, (JwtSecurityToken)validated);
    }
}
