using System.Net;

using Polly;

using RestFetch;

using RevokeCNCerts.Core.Catalog;

namespace RevokeCNCerts.Cli.Composition;

[Retry(MaxRetryAttempts = 3, Delay = 0.5, BackoffType = DelayBackoffType.Exponential, UseJitter = true)]
[Timeout(AttemptTimeout = 15, TotalTimeout = 60)]
internal sealed partial class CatalogDownloadApi : IRestFetchApi<CatalogDownloadApi> {
	[Get("{relativePath}")]
	public partial Task<HttpResponseMessage> GetRawAsync([Param(UrlEncode = false)] string relativePath, CancellationToken ct = default);
}

internal sealed class RestFetchCatalogHttpClient : ICatalogHttpClient, IDisposable {
	private readonly CatalogDownloadApi _api;

	public RestFetchCatalogHttpClient(Uri baseUrl, string? proxyOverride = null) {
		var handler = new SocketsHttpHandler {
			PooledConnectionLifetime = TimeSpan.FromMinutes(2),
			AutomaticDecompression = DecompressionMethods.All,
			UseProxy = true
		};

		if (!string.IsNullOrWhiteSpace(proxyOverride)) {
			handler.Proxy = new WebProxy(proxyOverride);
		}

		var options = new HttpClientProxyOptions.HttpClientProxyMessageHandlerOptions(handler) {
			SharedHandler = false
		};
		var proxy = new HttpClientProxy(options) {
			BaseAddress = baseUrl.GetLeftPart(UriPartial.Authority)
		};
		_api = RestFetchService.For<CatalogDownloadApi>(sharedClient: false, proxy).Build();
	}

	public async Task<byte[]> GetBytesAsync(Uri url, CancellationToken ct) {
		using var response = await _api.GetRawAsync(url.PathAndQuery, ct).ConfigureAwait(false);
		response.EnsureSuccessStatusCode();
		return await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
	}

	public void Dispose() => _api.Dispose();
}