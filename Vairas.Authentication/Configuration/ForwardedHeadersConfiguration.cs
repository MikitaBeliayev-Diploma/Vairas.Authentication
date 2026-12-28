namespace Vairas.Authentication.Configuration;

public static class ForwardedHeadersConfiguration
{
    /// <summary>
    /// Browser requests arrive through the gateway, so the connection shows the gateway's address. The client's
    /// address is taken from the header only when the sender is a listed proxy; an empty list trusts nobody.
    /// </summary>
    public static IServiceCollection AddTrustedProxies(this IServiceCollection services)
    {
        services
            .AddOptions<ForwardedHeadersOptions>()
            .Configure<IOptions<RateLimitOptions>>(
                (options, limits) =>
                {
                    var proxies = limits.Value.TrustedProxies;
                    options.ForwardedHeaders =
                        proxies.Length > 0 ? ForwardedHeaders.XForwardedFor : ForwardedHeaders.None;
                    options.ForwardLimit = 1;
                    options.KnownProxies.Clear();
                    options.KnownIPNetworks.Clear();
                    foreach (var proxy in proxies)
                    {
                        options.KnownProxies.Add(IPAddress.Parse(proxy));
                    }
                }
            );
        return services;
    }
}
