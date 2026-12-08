# RestFetch API, Hooks, Resilience, DI & Diagnostics Reference

Load this reference when configuring advanced attributes, custom hooks/serializers/deserializers, `HttpClientProxyOptions`, Polly v8 resilience, `RestFetch.Extensions` DI, or troubleshooting diagnostics (`RF0001`–`RF0031`, `RestFetch0100`).

## 1. Attributes Summary

All attributes are injected by `RestFetch.SourceGenerator` into the `RestFetch` namespace as `internal` `[EmbeddedAttribute]` types (except `[TransportDefaults]`, which is `public` in `RestFetch.Common`).

### HTTP Verb Attributes (Method only, `AllowMultiple = false`)
`[Get(path = "/")]`, `[Post]`, `[Put]`, `[Patch]`, `[Delete]`, `[Head]`, `[Options]`, `[Connect]`, `[Trace]`.
- Supports relative routes, `{placeholder}` / `{param.Prop}` templates, static query strings (`"/items?v=1"`), or full absolute URLs (`"https://..."`, ignoring `BaseAddress`).

### Address, Proxy & Status Attributes
- `[BaseAddress(string baseAddress)]` (`Class | Interface | Method`) — Cannot be `null` (`RF0005`).
- `[HttpClientProxy<TProxy>(ConfigureAwait = false)]` (`Class | Interface`) — Binds a custom `IHttpClientProxy<TProxy, TResponse>`. Defaults to `HttpClientProxy`.
- `[AllowAnyStatusCode]` (`Class | Interface | Method`) — Bypasses `IExceptionFactory` so non-2xx responses proceed to deserialization and `OnSuccess`.

### Parameter & Response Attributes
- `[Param]` / `[Param(string alias)]` / `[Param<TSerializer>]`: `Alias`, `UrlEncode = true`.
- `[Query]` / `[Query(string alias)]` / `[Query<TSerializer>]`: `Alias`, `ValueOnly = false`.
- `[Header]` (`Class | Interface | Method | Parameter`, `AllowMultiple = true`):
  - Type/method: `[Header("Key", "Value")]`, or `[Header("Key", null)]` to suppress an inherited static header.
  - Parameter: `[Header("Key")] string?` / `MediaTypeHeaderValue?`, or `[Header] IEnumerable<KeyValuePair<string, string>>?`.
- `[Metadata]` (`Method | Parameter`, `AllowMultiple = true`):
  - Method: `[Metadata("Key", value)]`.
  - Parameter: `[Metadata("Key")]` (still writes `key: null` when value is `null`) or `[Metadata] IEnumerable<KeyValuePair<string, object?>>?`.
- `[Body]` / `[Body(Type context)]` / `[Body<TSerializer>]`: `JsonContext`, `ConfigureAwait = false`, `TakeOwnershipOfSerializeResult = false`, `TakeOwnershipOfArgument = false` (forced `true` for `JsonBody<T>`).
- `[Response]` / `[Response(Type context)]` / `[Response<TDeserializer>]`: `JsonContext`, `ConfigureAwait = false`, `SkipNullableCheck = false`.

### Lifecycle Hook & ID Generator Attributes (`Class | Interface | Method`, method overrides type)
All hook attributes accept `ConfigureAwait = false` (except `[IdGenerator<T>]`):
- `[BeforeSend<THook>]` — `IBeforeSendHook<TBody>`, `IBeforeSendHook` (`HttpContent`), or `IBeforeSendHookAny`.
- `[AfterResponse<THook>]` — `IAfterResponseHook<TResponse>` or `IAfterResponseHook` (`HttpResponseMessage`).
- `[ExceptionFactory<TFactory>]` — `IExceptionFactory<TResponse>` or `IExceptionFactory`. Default: `DefaultExceptionFactory`.
- `[OnSuccess<THook>]` — `IOnSuccess`.
- `[OnError<THook>]` — `IOnError`.
- `[OnSseEventError<THook>]` — `IOnSseEventError`. Default: `DefaultOnSseEventError` (returns `true` to skip bad events).
- `[IdGenerator<TGenerator>]` — `IRequestIdGenerator`. Default: `RequestIdGenerator` (atomic incrementing `long`).

### Resilience Attributes (`Class | Interface | Method`)
- `[Retry]` / `[Retry(int maxRetryAttempts)]`:
  - `MaxRetryAttempts` (number of **retries** excluding the initial attempt; effective default `3`, i.e., up to 4 total attempts), `Delay` (seconds, default `2.0`), `MaxDelay` (seconds, default unlimited), `UseJitter = false` (±25%), `BackoffType = DelayBackoffType.Constant` (`Constant` / `Linear` / `Exponential`), `Ignore = false`, `AllowUnsafeHttpMethod = false`, `AllowUnsafeRequestBody = false`, `Predicate = typeof(...)` (`IRetryPredicate<TResponse>`), `OnRetry = typeof(...)` (`IOnRetry<TResponse>`).
- `[Timeout]` / `[Timeout(double totalTimeout)]`:
  - `AttemptTimeout` (seconds, per attempt; throws `RestFetchTimeoutException { IsAttemptTimeout = true }`), `TotalTimeout` (seconds, full request budget—up to deserialization for regular responses, or response headers for streams/raw responses; throws `RestFetchTimeoutException { IsAttemptTimeout = false }`), `Ignore = false`.

---

## 2. Hook, Serializer & Deserializer Contracts

All hooks and converters are **stateless `static abstract` interfaces** (zero instance allocation, static dispatch):

```csharp
// Path parameter serializer
public interface IParamSerializer<in TValue, out TReturn> {
	static abstract TReturn Serialize(string aliasKey, TValue value);
}
public interface IParamEncodeSerializer<in TValue, out TReturn> { // preferred when UrlEncode = true
	static abstract TReturn Encode(string aliasKey, TValue value);
}

// Request body converter (IRequestBodySerializer is shorthand for TRequestBodyContent = HttpContent)
public interface IRequestBodySerializer<TRequestBodyContent> {
	static abstract ValueTask<TRequestBodyContent> Serialize<TRequestBody>(
		TRequestBody? value, JsonSerializerContext? jsonContext, ApiContext context, CancellationToken cancellationToken);
}
public interface IRequestBodySerializer<in TRequestBody, TRequestBodyContent> {
	static abstract ValueTask<TRequestBodyContent> Serialize(
		TRequestBody? value, JsonSerializerContext? jsonContext, ApiContext context, CancellationToken cancellationToken);
}

// Response deserializer (IResponseBodyDeserializer is shorthand for TResponse = HttpResponseMessage)
public interface IResponseBodyDeserializer<in TResponse> where TResponse: IDisposable {
	static abstract Task<TReturn?> Parse<TReturn>(
		TResponse resp, ApiContext context, JsonSerializerContext? jsonContext, CancellationToken cancellationToken);
}
public interface IResponseBodyDeserializer<in TResponse, TReturn> where TResponse: IDisposable {
	static abstract Task<TReturn?> Parse(
		TResponse resp, ApiContext context, JsonSerializerContext? jsonContext, CancellationToken cancellationToken);
}

// Streaming deserializer
public interface IResponseAsyncEnumerableDeserializer<in TResponse> where TResponse: IDisposable {
	static abstract IAsyncEnumerable<SseEventResult<TReturn?>> Parse<TReturn>(
		TResponse resp, ApiContext context, JsonSerializerContext? jsonContext, CancellationToken cancellationToken);
}

// Lifecycle hooks (IBeforeSendHook is IBeforeSendHook<HttpContent>; IAfterResponseHook / IExceptionFactory default to HttpResponseMessage)
public interface IBeforeSendHook<in TRequestBodyContent> {
	static abstract Task BeforeSend(
		TRequestBodyContent? body, ApiContext context, ResourceManager resourceManager, CancellationToken token);
}
public interface IBeforeSendHookAny {
	static abstract Task BeforeSend<TRequestBodyContent>(
		TRequestBodyContent? body, ApiContext context, ResourceManager resourceManager, CancellationToken token);
}
public interface IAfterResponseHook<in TResponse> where TResponse: IDisposable {
	static abstract Task AfterResponse(
		TResponse resp, ApiContext context, ResourceManager resourceManager, CancellationToken token);
}
public interface IExceptionFactory<in TResponse> where TResponse: IDisposable {
	static abstract ValueTask<Exception?> CreateException(TResponse resp, ApiContext context, CancellationToken token);
}
public interface IOnSuccess {
	static abstract Task OnSuccess<TResponseBody>(TResponseBody? body, ApiContext context, CancellationToken token);
}
public interface IOnError {
	static abstract Task OnError(Exception? e, ApiContext context, CancellationToken token);
}
public interface IOnSseEventError {
	static virtual Task<bool> OnSseEventError(Exception exp, ApiContext context, CancellationToken cancellationToken)
		=> Task.FromResult(true);
}
public interface IRequestIdGenerator {
	static abstract RequestId NextId();
}
public interface IRetryPredicate<TResponse> where TResponse: IDisposable {
	static abstract Func<RetryPredicateArguments<TResponse>, ValueTask<bool>> CreateShouldHandle(RetryOptions<TResponse>? retryOptions, HttpMethod httpMethod);
	static abstract void ValidateRequestBody<TRequestBody>(TRequestBody? body, RetryOptions<TResponse>? retryOptions, ApiContext context);
	static virtual void ValidateHttpMethod(HttpMethod httpMethod, RetryOptions<TResponse>? retryOptions, ApiContext context) { /* rejects POST/PATCH/CONNECT unless AllowUnsafeHttpMethod */ }
	static virtual TimeSpan? ExtractRetryAfter(TResponse response) => null;
}
public interface IOnRetry<TResponse> where TResponse: IDisposable {
	static abstract ValueTask OnRetry(OnRetryArguments<TResponse> pollyOnRetryArgs);
}
```

### `ApiContext` & `HeaderCollection` Surface (for Hooks & Signing)
- `ApiContext`: `RequestId Id`, `object Client`, `object? Options`, `string MethodName`, `string ClassName`, `HttpMethod HttpMethod`, `Dictionary<string, object?>? Metadata`, `bool ReturnsAsyncEnumerable`, `string Url` (get/set; rolled back before retries), `HeaderCollection? Headers`, `ReturnTypeInfo ReturnTypeInfo`, `HeaderCollection EnsureHeaders()`.
- `HeaderCollection`: `Add(string key, string value)` (appends), `Set(string key, string value)` (case-insensitive replace), `Remove(string key)`.
- **Passing runtime secrets/DI state to `static abstract` hooks**: pass per-call values via `[Metadata("secret")]`, attach per-client config on custom `Client.Options` (read via `context.Options`), or use a DI `DelegatingHandler` via `.AddHttpMessageHandler<T>()` when constructor injection is preferred.
- **Inspecting request body in `BeforeSend` for HMAC signing**: use buffered bodies (`JsonBody<T>`, `RequestBodySerializer.JsonBuffered`, `byte[]`) so reading bytes does not consume a one-shot stream before `Client.SendAsync` or retries.

### Execution Order & `ResourceManager` Ownership
1. Guard (`_disposed`, `.Build()` freeze) -> register owned arguments (e.g., `JsonBody<T>`) in request-scope `ResourceManager`.
2. Initialize `TotalTimeout` linked `CancellationTokenSource`, allocate `RequestId`, build `ApiContext` (`Url`, `Headers`, `Metadata`).
3. If retry is enabled, validate `HttpMethod` and request body upfront.
4. Per-attempt loop (direct fast path if no Polly pipeline):
   - Before retries: reset attempt `ResourceManager`, restore `context.Url` and `HeaderSnapshot`.
   - Start `AttemptTimeout` linked CTS -> serialize body -> `BeforeSend` -> `Client.SendAsync` (`InTransport = true`) -> `AfterResponse`.
   - Polly evaluates retry predicate (checks `Retry-After <= MaxDelay` and remaining `TotalTimeout` budget).
5. Streaming/raw responses release `TotalTimeout` CTS here.
6. `ExceptionFactory` (skipped for raw `TResponse` and `[AllowAnyStatusCode]`) -> `ResponseBodyDeserializer` (nullable check) -> `OnSuccess`.
7. On failure at any stage: attribute `TotalTimeout` -> `OnError` (secondary exceptions inside `OnError` are swallowed) -> rethrow.
8. `finally`: dispose CTS and `ResourceManager` LIFO (resources passed to `resourceManager.Absolve(...)` like `Stream`/raw `TResponse` transfer to caller).

Register temporary `IDisposable` resources created inside `BeforeSend` / `AfterResponse` via `resourceManager.TakeOwnership(res)` so they are deterministically disposed at attempt end (or `Promote(res)` to promote to request scope).

---

## 3. `HttpClientProxy` & `HttpClientProxyOptions`

`HttpClientProxyOptions` is a C# 15 `readonly union` with two variants inheriting `HttpClientProxyCommonOptions` (`SerializerOptions`, `DeserializerOptions`, `CompletionOption = HttpCompletionOption.ResponseHeadersRead`):

```csharp
var handler = new SocketsHttpHandler {
	PooledConnectionLifetime = TimeSpan.FromMinutes(2),
	AutomaticDecompression = System.Net.DecompressionMethods.All
};

var options = new HttpClientProxyOptions.HttpClientProxyMessageHandlerOptions(handler) {
	SharedHandler = false, // true = HttpClientProxy.Dispose() leaves handler alive
	CompletionOption = HttpCompletionOption.ResponseHeadersRead,
	SerializerOptions = mySerializeOpts,
	DeserializerOptions = myDeserializeOpts
};

using var proxy = new HttpClientProxy(options) { BaseAddress = "https://api.example.com" };
// External proxy defaults to sharedClient = true (api.Dispose() will NOT dispose proxy)
using var api = RestFetchService.For<UsersApi>(proxy).Build();
```

For `IHttpClientFactory`, use `HttpClientProxyOptions.HttpClientProxyFactoryOptions(Func<HttpClient> factory)` (clients returned by `factory` are never prematurely disposed by `ResourceManager`).

### Default JSON Options & Converters
- With `JsonContext`: `RequestBodySerializer.DefaultAotOptions` / `ResponseBodyDeserializer.DefaultAotOptions` cached per context via `JsonOptionsCache` (zero reflection, `CamelCase`, `IncludeFields = true`, `RespectNullableAnnotations = true`, `DefaultIgnoreCondition = WhenWritingNull`, `ReferenceHandler.IgnoreCycles`, CJK-preserving `JavaScriptEncoder`). Deserialization registers all 12 `EmptyStringTo*Converter`s (`SByte`, `Byte`, `Short`, `UInt16`, `Int`, `UInt32`, `Long`, `UInt64`, `Decimal`, `Float`, `Double`, `Bool`) converting `""` to `null` for nullable primitives.
- Without `JsonContext`: JIT falls back to reflection (adding `JsonStringEnumConverter(CamelCase)`); Native AOT (`JsonSerializerIsReflectionEnabledByDefault=false`) trims reflection paths and throws an actionable `InvalidOperationException`.

---

## 4. Client Instantiation & Runtime Resilience Configuration

### `RestFetchService` Factory Overloads (`IRestFetchApi<TSelf>` is shorthand for `IRestFetchApi<TSelf, HttpResponseMessage>`)
- `RestFetchService.For<TApi>()` — internal `HttpClientProxy` (`sharedClient: false`)
- `RestFetchService.For<TApi>(string baseAddress)` — internal `HttpClientProxy` with runtime `BaseAddress`
- `RestFetchService.For<TApi>(IHttpClientProxyService<HttpResponseMessage> client)` — external proxy (`sharedClient: true`; `api.Dispose()` leaves `client` alive)
- `RestFetchService.For<TApi>(bool sharedClient, IHttpClientProxyService<HttpResponseMessage> client)`
- For custom `TResponse`: `RestFetchService<TResponse>.For<TApi>(...)` or generated `TApi.Create(...)`.

### `IRestFetchApiService` Methods (Call before `.Build()`)
- `AddRetry(RetryOptions<TResponse>?)` / `AddRetry(RetryStrategyOptions<TResponse>?)`
- `AddRetryFor(string methodName, RetryOptions<TResponse>?)` / `AddRetryFor(string methodName, RetryStrategyOptions<TResponse>?)`
- `AddTimeout(TimeoutOptions?)` / `AddTimeout(TimeoutStrategyOptions?)`
- `AddTimeoutFor(string methodName, TimeoutOptions?)` / `AddTimeoutFor(string methodName, TimeoutStrategyOptions?)`
- `AddResiliencePipeline(ResiliencePipeline<TResponse>)` / `AddResiliencePipelineFor(string methodName, ResiliencePipeline<TResponse>)` (mutually exclusive with `Retry`/`Timeout`)
- `Build()` — freezes configuration into an immutable per-method pipeline array; thread-safe for concurrent calls afterward.

Read `ApiContext` inside Polly callbacks via the generated static field `public static readonly ResiliencePropertyKey<ApiContext> ApiContextKey`: `args.Context.Properties.TryGetValue(MyApi.ApiContextKey, out var ctx)`.

---

## 5. Dependency Injection (`RestFetch.Extensions`)

All `Add*` methods register singletons using **.NET standard Last-Write-Wins (overwrite) semantics** with isolated internal `proxyKey` + named `HttpClient` tokens so test overrides (e.g., `ConfigureTestServices`) replace proxy, API, and `IHttpClientBuilder` atomically without split-brain. Only `TryAddDefaultHttpClientProxyService` is idempotent.

```csharp
using RestFetch.Extensions;

// Concrete API group (returns IHttpClientBuilder; options passes HttpClientProxyCommonOptions for Serializer/DeserializerOptions)
services.AddRestFetchApi<UsersApi>(
	baseAddress: "https://api.example.com",
	configure: (api, proxy) => { /* api: UsersApi, proxy: IHttpClientProxyService<HttpResponseMessage> */ },
	options: new HttpClientProxyOptions.HttpClientProxyCommonOptions {
		SerializerOptions = mySerializeOpts,
		DeserializerOptions = myDeserializeOpts
	});

// Pure contract interface + implementation (both resolve the same singleton)
services.AddRestFetchApi<IUsersContract, UsersApi>(baseAddress: "https://api.example.com");

// Keyed registration (object serviceKey; same optional parameters)
services.AddKeyedRestFetchApi<IUsersContract, UsersApi>("eu", baseAddress: "https://eu.api.example.com");

// Bind to an existing keyed IHttpClientProxyService<TResponse> (any transport)
services.AddKeyedHttpClientProxyService("shared-proxy", baseAddress: "https://api.example.com", options: commonOptions);
services.AddRestFetchApiWithProxy<IUsersContract, UsersApi, HttpResponseMessage>("shared-proxy");
services.AddKeyedRestFetchApiWithProxy<IUsersContract, UsersApi, HttpResponseMessage>("svc-key", "shared-proxy");
```

---

## 6. Exception Hierarchy (`RestFetchException`)

| Exception | Key Members | When Thrown |
|---|---|---|
| `RestFetchApiException` | `MethodName`, `RequestId`, `HttpVersion`, `ReasonPhrase`, `StatusCode`, `ResponseBody` | Non-2xx status from `DefaultExceptionFactory` |
| `RestFetchTimeoutException` | `MethodName`, `RequestId`, `Timeout`, `IsAttemptTimeout` | `AttemptTimeout` (`true`) or `TotalTimeout` (`false`) exceeded |
| `ReturnTypeException` | `MethodName`, `ClassName` | Non-nullable return type received `null`/`204` without `SkipNullableCheck = true` |
| `RestFetchHeaderException` | `Key`, `Value` | Invalid header name/value or setting content header (e.g., `Content-Type`) without a body |
| `RestFetchRetryException` | `Message` | Unsafe HTTP method (`POST`/`PATCH`/`CONNECT`) or unreplayable body (`Stream`/`HttpContent`) on retried endpoint |
| `RestFetchContentException` | `Message` | `HttpClientProxy` received non-`HttpContent` transport body |

---

## 7. Compiler Diagnostics Quick Reference

| ID | Severity | Cause / Fix |
|---|---|---|
| `RF0001` | Error | API group declared on `struct` -> use `partial class` or `partial interface`. |
| `RF0002` | Error | Missing `partial` on API group or enclosing type -> add `partial` to all enclosing types. |
| `RF0003` / `RF0004` | Error | Invalid `[Header]` / `[Metadata]` ctor or placement. |
| `RF0005` | Error | `[BaseAddress(null)]` -> supply non-null URL string. |
| `RF0006` | Error | Unannotated parameter -> add `[Param]`/`[Query]`/`[Header]`/`[Metadata]`/`[Body]` (only `CancellationToken` exempt). |
| `RF0007` | Error | Multiple `CancellationToken` parameters on one method. |
| `RF0008` | Error | `ref`/`in`/`out` parameter modifier not allowed. |
| `RF0009` | Error | Multiple `[Body]` parameters on one method. |
| `RF0010` | Error | Invalid `[Body]` parameter type (e.g., plain `abstract class` without `[JsonPolymorphic]`/`[JsonConverter]`; `JsonNode` is allowed). |
| `RF0011` / `RF0012` | Error | Invalid `[Param]` nested member path or placeholder `{name}` missing from route template. |
| `RF0013` | Error | `[Query]` alias is null/empty -> supply non-empty key or set `ValueOnly = true`. |
| `RF0014` | Error | Duplicate `[Param]` alias on the same method. |
| `RF0015` / `RF0016` / `RF0018` / `RF0022` | Error | Custom `[Query<T>]` / `[Body<T>]` / `[Response<T>]` / `[Param<T>]` type does not implement the required contract. |
| `RF0017` | Error | Unsupported return type -> use `Task`/`ValueTask`/`Task<T>`/`ValueTask<T>`/`IAsyncEnumerable<T>`/`IObservable<T>`. |
| `RF0019` | Error | `JsonContext` does not inherit `JsonSerializerContext`. |
| `RF0020` / `RF0021` / `RF0023` | Error | `Predicate`, `OnRetry`, or lifecycle hook does not implement its matching contract interface. |
| `RF0024` | Error | Conflicting inherited attributes across multiple base interfaces -> redeclare on derived interface. |
| `RF0025` | Error | `partial interface` API group has a non-HTTP abstract method without default implementation. |
| `RF0026` | Error | Custom non-`HttpResponseMessage` `TResponse` missing handlers -> add `[TransportDefaults]` on proxy or explicit attributes on methods. |
| `RF0027` | Warning | Overloaded method names share runtime `Add*For(nameof(...))` key -> rename methods if distinct runtime policies are needed. |
| `RF0028` | Error | Duplicate mutually exclusive attributes on same method or parameter. |
| `RF0029` | Error | Invalid `[Timeout]` (negative/non-finite or `AttemptTimeout > TotalTimeout`). |
| `RF0030` | Warning | `AttemptTimeout * (MaxRetryAttempts + 1) > TotalTimeout` -> increase `TotalTimeout` or reduce retries/attempt timeout. |
| `RF0031` | Error | Invalid `[Retry]` (negative/non-finite or `MaxDelay < Delay`). |
| `RestFetch0100` | Info | JSON method missing `JsonContext` -> add `JsonContext = typeof(...)` for Native AOT. |
