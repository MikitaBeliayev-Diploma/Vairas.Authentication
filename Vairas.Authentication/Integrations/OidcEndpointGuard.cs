namespace Vairas.Authentication.Integrations;

internal static class OidcEndpointGuard
{
    /// <summary>
    /// Refuses an address a provider's metadata points to unless it is HTTPS, carries no credentials or fragment,
    /// and its host is the issuer's own or one configured for that provider. The metadata is fetched from the
    /// network, so it must not be able to direct the service to an arbitrary host.
    /// </summary>
    public static void Check(string? address, OidcProviderOptions provider, bool allowLoopbackHttp)
    {
        if (
            !Uri.TryCreate(address, UriKind.Absolute, out var uri)
            || !string.IsNullOrEmpty(uri.UserInfo)
            || !string.IsNullOrEmpty(uri.Fragment)
            || uri.Scheme != Uri.UriSchemeHttps
                && !(allowLoopbackHttp && uri.IsLoopback && uri.Scheme == Uri.UriSchemeHttp)
        )
        {
            throw new ServiceUnavailableException();
        }

        var hosts = provider.EndpointHosts.Length == 0 ? [new Uri(provider.Issuer).Host] : provider.EndpointHosts;
        if (!hosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase))
        {
            throw new ServiceUnavailableException();
        }
    }
}
