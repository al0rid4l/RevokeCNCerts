# RestFetch Native & Custom Transports Reference

Load this reference when using **`RestFetch.Transport.Hyper`**, **`RestFetch.Transport.Impersonate`**, or writing a custom `IHttpClientProxy<TSelf, TResponse>` with `[TransportDefaults]`.

## Choosing a Transport

| Transport | Underlying Engine | Best For |
|---|---|---|
| Default `HttpClientProxy` (`RestFetch.Core`) | BCL `SocketsHttpHandler` | General microservices, ultra-low-latency local loopback calls, standard `DelegatingHandler` ecosystems. |
| `HyperProxy` (`RestFetch.Transport.Hyper`) | Rust `hyper 1.x` + `rustls 0.23` | Long-RTT / high-concurrency HTTP/2, minimizing GC tail latency (66–77% lower managed heap alloc, up to 75% fewer Gen0 GCs via zero-copy `BodySpan`). |
| `ImpersonateProxy` (`RestFetch.Transport.Impersonate`) | Rust `wreq 6` + `wreq-util 3` + **BoringSSL** | Browser TLS/HTTP2 fingerprint emulation (JA3/JA4, GREASE, ALPS, X25519MLKEM768, Akamai H2 header order), SOCKS5/SOCKS5h proxies, `zstd`, session cookie store. |

Both native packages bundle prebuilt libraries for `win-x64`, `linux-x64`, `linux-arm64`, and `osx-arm64`, support Native AOT, and use isolated C-ABI symbol prefixes (`rf_hyper_*` and `rf_imp_*`) so they coexist cleanly in the same .NET process.

---

## 1. `RestFetch.Transport.Hyper`

```shell
dotnet add package RestFetch.Transport.Hyper
```

`HyperProxy` declares `[TransportDefaults(...)]` (with `HyperExceptionFactory`, `HyperRetryPredicate`, `HyperRequestBodySerializer`, `HyperResponseDeserializer`), so switching an API group requires zero per-method boilerplate:

```csharp
using RestFetch;
using RestFetch.Transport.Hyper;

[BaseAddress("https://api.example.com")]
[HttpClientProxy<HyperProxy>]
public sealed partial class FastUsersApi: IRestFetchApi<FastUsersApi, HyperResponse> {
	[Get("/users/{id}")]
	[Response(JsonContext = typeof(AppJsonContext))]
	public partial Task<User?> GetUserAsync([Param] int id, CancellationToken ct = default);

	// Form submission requires explicit serializer on Hyper
	[Post("/oauth/token")]
	public partial Task<string> ExchangeTokenAsync(
		[Body<HyperRequestBodySerializer.Form>] Dictionary<string, string?> form,
		CancellationToken ct = default);

	// Pull-based streaming SSE with backpressure
	[Get("/events")]
	[Response(JsonContext = typeof(AppJsonContext))]
	public partial IAsyncEnumerable<SseEvent<User?>> WatchEventsAsync(CancellationToken ct = default);
}

// Standalone
using var api = RestFetchService<HyperResponse>.For<FastUsersApi>().Build();
// Or via generated Create(): using var api = FastUsersApi.Create().Build();
```

### `HyperClientOptions`
| Property | Type | Default | Notes |
|---|---|---|---|
| `HttpVersionMode` | `HyperHttpVersionMode` | `Auto` | `Auto` (ALPN H2/H1), `Http1Only`, `Http2PriorKnowledge` (incl. h2c) |
| `AutomaticDecompression` | `bool` | `true` | `gzip`, `deflate`, `br` |
| `AllowAutoRedirect` | `bool` | `true` | Follows 301/302/303/307/308; strips `Authorization`/`Cookie` cross-origin |
| `MaxAutomaticRedirections` | `byte` | `10` | Max redirect hops |
| `DangerAcceptInvalidCertificates` | `bool` | `false` | Dev/test self-signed certs only |
| `MaxIdleConnectionsPerHost` | `int` | `64` | Connection pool idle cap per host |
| `PooledConnectionIdleTimeout` | `TimeSpan` | `90s` | Idle connection eviction |
| `ConnectTimeout` | `TimeSpan?` | `null` | TCP/TLS connect timeout |
| `WorkerThreads` | `int` | `0` | `0` = auto `available_parallelism().clamp(2, 4)` |
| `ProxyAddress` | `string?` | `null` | `http://` or `https://` (falls back to `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`) |
| `DefaultUserAgent` | `string?` | `null` | Default `User-Agent` |
| `SerializerOptions` / `DeserializerOptions` | `JsonSerializerOptions?` | `null` | Transport-level JSON options |

### Keyed DI (`RestFetch.Transport.Hyper`)
`RestFetch.Transport.Hyper` ships its own Keyed DI extension methods in namespace `RestFetch.Transport.Hyper` (no separate `RestFetch.Extensions` package needed). Multiple APIs share one underlying Tokio runtime and connection pool by default, each with an isolated `BaseAddress` via `ScopedBaseAddressHyperProxy`. All `Add*` methods are Last-Write-Wins; `TryAddDefaultHyperTransport` is idempotent.

Available overloads (omitting `transportKey` binds to the default shared pool; all accept optional `Action<TApiImpl, IHttpClientProxyService<HyperResponse>>? configure = null`):
- `TryAddDefaultHyperTransport(Action<HyperClientOptions>? configure = null)`
- `AddHyperTransport(Action<HyperClientOptions>? configure = null)` / `AddKeyedHyperTransport(object transportKey, Action<HyperClientOptions>? configure = null)`
- `AddHyperRestFetchApi<TApiImpl>(baseAddress = null, transportKey = null, configure = null)` / `AddHyperRestFetchApi<TApi, TApiImpl>(...)`
- `AddKeyedHyperRestFetchApi<TApiImpl>(object serviceKey, baseAddress = null, transportKey = null, configure = null)` / `AddKeyedHyperRestFetchApi<TApi, TApiImpl>(...)`

```csharp
using Microsoft.Extensions.DependencyInjection;
using RestFetch.Transport.Hyper;

// Shared default Tokio runtime & connection pool
services.AddHyperTransport(o => {
	o.MaxIdleConnectionsPerHost = 128;
	o.ConnectTimeout = TimeSpan.FromSeconds(5);
});
services.AddHyperRestFetchApi<IUsersContract, FastUsersApi>(baseAddress: "https://users.example.com");
services.AddHyperRestFetchApi<FastBillingApi>(baseAddress: "https://billing.example.com");

// Dedicated keyed transport pool (e.g., proxied)
services.AddKeyedHyperTransport("proxied", o => o.ProxyAddress = "http://127.0.0.1:8080");
services.AddKeyedHyperRestFetchApi<IUsersContract, FastUsersApi>(
	serviceKey: "users-proxied",
	baseAddress: "https://internal.example.com",
	transportKey: "proxied");
```
> **Notes**:
> - For the two-type-argument overloads (`AddHyperRestFetchApi<TApi, TApiImpl>`), `TApi` must be a pure contract interface that does **not** inherit `IRestFetchApi<,>` (`CS8920`).
> - `[Body]` on `HyperProxy` and `ImpersonateProxy` automatically handles `string`, `byte[]`, `ReadOnlyMemory<byte>`, `Stream`, `IStreamFactory`, `FileInfo`/`RestFetchFileInfo` (multipart), `JsonBody<T>`, and JSON POCOs; only `application/x-www-form-urlencoded` requires explicit `[Body<HyperRequestBodySerializer.Form>]` / `[Body<ImpersonateRequestBodySerializer.Form>]`.

### `HyperResponse`, `HyperRequestBody` & `HyperTransportException`
- `HyperResponse` (`IDisposable`): `StatusCode`, `IsSuccessStatusCode`, `IsStreaming`, `Version`, `ReasonPhrase`, `BodyLength`, `HeaderCount`, `ContentType`, `MediaType`, `ContentLength`, zero-copy `ReadOnlySpan<byte> BodySpan` (valid until `Dispose()`), `TryGetHeaderValue(string)`, `SnapshotHeaders()`, `ReadAsString()`, `ReadAsStringAsync(ct)`, `ReadAsByteArray()`, `ReadAsByteArrayAsync(ct)`, `AsStream()`.
- `HyperRequestBody` (`IDisposable`): pooled buffer (`FromString(text, contentType)`, `FromBytes(bytes, contentType)`).
- `HyperTransportException : HttpRequestException`: exposes native `ErrorCode`.

---

## 2. `RestFetch.Transport.Impersonate`

```shell
dotnet add package RestFetch.Transport.Impersonate
```

`ImpersonateProxy` declares `[TransportDefaults(...)]` (`ImpersonateExceptionFactory`, `ImpersonateRetryPredicate`, `ImpersonateRequestBodySerializer`, `ImpersonateResponseDeserializer`; use `[Body<ImpersonateRequestBodySerializer.Form>]` for forms).

```csharp
using RestFetch;
using RestFetch.Transport.Impersonate;

[BaseAddress("https://target.example.com")]
[HttpClientProxy<ImpersonateProxy>]
public sealed partial class ScraperApi: IRestFetchApi<ScraperApi, ImpersonateResponse> {
	[Get("/api/feed")]
	public partial Task<string> GetFeedAsync(CancellationToken ct = default);
}

using var proxy = new ImpersonateProxy(new ImpersonateClientOptions {
	Profile = BrowserProfile.Chrome149,
	Platform = BrowserPlatform.Windows,
	EnableCookieStore = true,
	ProxyAddress = "socks5h://127.0.0.1:1080"
});
using var api = RestFetchService<ImpersonateResponse>.For<ScraperApi>(proxy).Build();
var body = await api.GetFeedAsync();
```

### `BrowserProfile` & `BrowserPlatform`
- **Special profiles**: `BrowserProfile.None` (plain BoringSSL, no impersonation), `BrowserProfile.Random` (uniform random), `BrowserProfile.WeightedRandom` (market-share weighted).
- **Preset profiles**:
  - Chrome: `Chrome120`, `Chrome131`, `Chrome136`, `Chrome142`, `Chrome145`, `Chrome147`, `Chrome148`, `Chrome149` (default)
  - Edge: `Edge131`, `Edge136`, `Edge142`, `Edge147`, `Edge148`
  - Firefox: `Firefox128`, `Firefox136`, `Firefox142`, `Firefox148`, `Firefox150`, `Firefox151`, `FirefoxAndroid135`
  - Safari: `Safari17Dot6`, `Safari18`, `Safari18Dot5`, `Safari26`, `Safari26Dot2`, `Safari26Dot4`, `SafariIos18Dot1Dot1`, `SafariIos26Dot2`
  - Opera / OkHttp: `Opera120`, `Opera130`, `Opera131`, `OkHttp4Dot12`, `OkHttp5`
  - Escape hatch for 100+ `wreq-util` profiles: `BrowserProfile.FromName("chrome_100")` / `BrowserProfile.FromName("safari_ipad_18")`.
- **Platforms**: `BrowserPlatform.Default`, `Windows`, `MacOS`, `Linux`, `Android`, `Ios`.

`ImpersonateProxy` constructors: `ImpersonateProxy()` (defaults to `Chrome149`), `ImpersonateProxy(BrowserProfile profile, BrowserPlatform platform = default)`, and `ImpersonateProxy(ImpersonateClientOptions options)`.

### `ImpersonateClientOptions` (Additions & Differences vs. `HyperClientOptions`)
Shares `AllowAutoRedirect` (`true`), `MaxAutomaticRedirections` (`10`), `DangerAcceptInvalidCertificates` (`false`), `MaxIdleConnectionsPerHost` (`64`), `PooledConnectionIdleTimeout` (`90s`), `ConnectTimeout` (`null`), `WorkerThreads` (`0`), `SerializerOptions`, and `DeserializerOptions` with `HyperClientOptions` (plus `HttpVersionMode` of type `ImpersonateHttpVersionMode`). Additions/differences:
| Property | Type | Default | Notes |
|---|---|---|---|
| `Profile` | `BrowserProfile` | `BrowserProfile.Chrome149` | TLS/H2/header fingerprint profile |
| `Platform` | `BrowserPlatform` | `BrowserPlatform.Default` | Controls `Sec-Ch-Ua-Platform` and `User-Agent` OS |
| `EmulateHttp2` | `bool` | `true` | Browser HTTP/2 SETTINGS & pseudo-header order |
| `EmulateHeaders` | `bool` | `true` | Auto-injects browser default headers in authentic wire order |
| `AutomaticDecompression` | `bool` | `true` | `gzip`, `deflate`, `br`, and **`zstd`** |
| `EnableCookieStore` | `bool` | `false` | Session cookie store across redirects/requests (opt-in) |
| `ProxyAddress` | `string?` | `null` | Supports `http://`, `https://`, **`socks5://`**, **`socks5h://`** (remote DNS) |
| `DefaultUserAgent` | `string?` | `null` | Overrides emulated `User-Agent` when set; leave `null` to keep profile UA |

### Keyed DI (`RestFetch.Transport.Impersonate`)
Mirrors Hyper DI (`TryAddDefaultImpersonateTransport`, `AddImpersonateTransport`, `AddKeyedImpersonateTransport`, `AddImpersonateRestFetchApi`, `AddKeyedImpersonateRestFetchApi`):

```csharp
services.AddKeyedImpersonateTransport("chrome-us", o => {
	o.Profile = BrowserProfile.Chrome149;
	o.Platform = BrowserPlatform.Windows;
	o.EnableCookieStore = true;
	o.ProxyAddress = "socks5h://127.0.0.1:1080";
});
services.AddKeyedImpersonateRestFetchApi<ScraperApi>(
	serviceKey: "us-scraper",
	baseAddress: "https://target.example.com",
	transportKey: "chrome-us");
```

---

## 3. Custom `IHttpClientProxy<TSelf, TResponse>` & `[TransportDefaults]`

To integrate any custom transport (mock proxy for tests, custom FFI, gRPC/IPC bridge):

1. Implement `IHttpClientProxy<TMyProxy, TMyResponse>` (where `TMyResponse : IDisposable`). Always implement `Options` (even as `public object? Options { get; init; }`) because `ApiContext` reads it on every request.
2. If `TMyResponse` is not `HttpResponseMessage`, decorate `TMyProxy` with `[TransportDefaults]` (from `RestFetch.Common`) so API groups don't trigger `RF0026`:

```csharp
[TransportDefaults(
	ExceptionFactory = typeof(MyExceptionFactory),
	RetryPredicate = typeof(MyRetryPredicate),
	BodySerializer = typeof(MyRequestBodySerializer),
	ResponseDeserializer = typeof(MyResponseDeserializer))] // suite with nested Stream/PlainText/ByteArray/JsonNode/JsonDocument/Json/ApiResponse/AsyncEnumerable or single IResponseBodyDeserializer<TMyResponse>
public sealed class MyProxy(string? baseAddress): IHttpClientProxy<MyProxy, MyResponse> {
	public string? BaseAddress { get; set; } = baseAddress;
	public object? Options { get; init; }
	public static MyProxy Create(string? baseAddress) => new(baseAddress);

	public Task<MyResponse> SendAsync<TRequestBodyContent>(
		TRequestBodyContent? body,
		ApiContext context,
		ResourceManager resourceManager,
		CancellationToken token) { /* ... */ }

	public void Dispose() { }
}
```
> **Testing tip**: For unit testing standard `HttpResponseMessage` API groups without hitting the network, implement a lightweight `IHttpClientProxy<StubProxy, HttpResponseMessage>` (returning `HttpResponseMessage` directly) and pass it to `RestFetchService.For<MyApi>(stubProxy).Build()`.
