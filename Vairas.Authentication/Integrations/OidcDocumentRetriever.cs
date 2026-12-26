namespace Vairas.Authentication.Integrations;

/// <summary>
/// Downloads a provider's metadata and key documents. Every address is checked before it is called, and the
/// size of an answer is limited.
/// </summary>
internal sealed class OidcDocumentRetriever(HttpClient client, OidcProviderOptions provider, bool allowLoopbackHttp)
    : IDocumentRetriever
{
    public async Task<string> GetDocumentAsync(string address, CancellationToken cancel)
    {
        OidcEndpointGuard.Check(address, provider, allowLoopbackHttp);
        using var response = await client.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, cancel);
        response.EnsureSuccessStatusCode();
        await response.Content.LoadIntoBufferAsync(IntegrationConstants.OidcMaxResponseBytes, cancel);
        return await response.Content.ReadAsStringAsync(cancel);
    }
}
