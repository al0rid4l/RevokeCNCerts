using System.Net;

using Polly;

using RestFetch;

using RevokeCNCerts.Core.Catalog;

namespace RevokeCNCerts.Cli.Composition;

[Retry(MaxRetryAttempts = 3, Delay = 0.5, BackoffType = DelayBackoffType.Exponential, UseJitter = true)]
[Timeout(AttemptTimeout = 15, TotalTimeout = 60)]
internal sealed partial class CatalogDownloadApi : IRestFetchApi<CatalogDownloadApi> {
	[Get("{url}")]
	public partial Task<HttpResponseMessage> GetRawAsync([Param(UrlEncode = false)] string url, CancellationToken ct = default);
}

internal sealed class RestFetchCatalogHttpClient : ICatalogHttpClient, IDisposable {
	private readonly CatalogDownloadApi _api;

	public RestFetchCatalogHttpClient(string? proxyOverride = null) {
		var handler = new SocketsHttpHandler {
			PooledConnectionLifetime = TimeSpan.FromMinutes(2),
			AutomaticDecompression = DecompressionMethods.All,
			UseProxy = true
		};

		var effectiveProxy = ResolveProxyAddress(proxyOverride);
		if (!string.IsNullOrWhiteSpace(effectiveProxy)) {
			handler.Proxy = new WebProxy(effectiveProxy);
		}

		var options = new HttpClientProxyOptions.HttpClientProxyMessageHandlerOptions(handler) {
			SharedHandler = false
		};
		var proxy = new HttpClientProxy(options);
		_api = RestFetchService.For<CatalogDownloadApi>(sharedClient: false, proxy).Build();
	}

	public async Task<byte[]> GetBytesAsync(Uri url, CancellationToken ct) {
		using var response = await _api.GetRawAsync(url.AbsoluteUri, ct).ConfigureAwait(false);
		response.EnsureSuccessStatusCode();
		return await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
	}

	public void Dispose() => _api.Dispose();

	private static string? ResolveProxyAddress(string? proxyOverride) {
		if (!string.IsNullOrWhiteSpace(proxyOverride)) {
			return proxyOverride;
		}

		return Environment.GetEnvironmentVariable("HTTPS_PROXY")
			?? Environment.GetEnvironmentVariable("https_proxy")
			?? Environment.GetEnvironmentVariable("HTTP_PROXY")
			?? Environment.GetEnvironmentVariable("http_proxy");
	}
}