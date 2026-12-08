# RestFetch.WebUtilities Standalone Reference

Load this reference when using **`RestFetch.WebUtilities`** directly (bundled in `RestFetch.Core`, or installable standalone via `dotnet add package RestFetch.WebUtilities`) for high-performance query string serialization/parsing, URL encoding/decoding, or zero-copy SIMD SSE parsing.

## 1. `QueryString` & `FastQueryString`

```csharp
using RestFetch.WebUtilities;

// Parse & inspect
var qs = QueryString.Parse("a=1&b=hello%20world&a=2");
var aValues = qs["a"]; // ["1", "2"]
if (QueryString.TryParse("x=42&y=ok", out var parsed)) { /* ... */ }

// Mutate & render
qs.Add("tag", "dotnet");
qs.Set("a", "99");
qs.Remove("b");
string withoutQuestionMark = qs.ToUriComponent(); // "a=99&tag=dotnet"
string withQuestionMark = qs.Value;               // "?a=99&tag=dotnet"

// Fast one-shot query builder backed by Utf16ValueStringBuilder (must dispose)
using var fast = new FastQueryString();
fast.Add("page", 1);
fast.Add("q", "a b&c");
string query = fast.ToString();
```

Both `QueryString<TEncoder>` and `FastQueryString<TEncoder>` accept a custom `IURLEncoder` (default uses `UrlEncoder.Default`).

## 2. Zero-Allocation Custom `[Query<TSerializer>]` via `IQueryStringAppender<T>`

`RestFetch.SourceGenerator` dispatches `[Query<TSerializer>]` to `IQueryStringAppender<T>` first (zero intermediate string allocation via `QueryStringBuilderWriter`, which uses SIMD `SearchValues<char>` bypass + `stackalloc char[256]` + `ISpanFormattable`), falling back to `IAliasQueryStringSerializer<T>` / `IQueryStringSerializer<T>`:

```csharp
using RestFetch.WebUtilities;

public sealed class DateOnlyQueryAppender: IQueryStringAppender<DateOnly> {
	public static void Append<TWriter>(ref TWriter writer, ReadOnlySpan<char> aliasKey, DateOnly value)
		where TWriter: struct, IQueryStringWriter, allows ref struct {
		if (!aliasKey.IsEmpty) {
			writer.AppendEncoded(aliasKey);
			writer.AppendRaw('=');
		}
		Span<char> buf = stackalloc char[10];
		value.TryFormat(buf, out var written, "yyyy-MM-dd");
		writer.AppendRaw(buf[..written]);
	}
}
```

Use directly on an endpoint parameter:
```csharp
[Get("/reports")]
public partial Task<string> GetReports([Query<DateOnlyQueryAppender>("from")] DateOnly fromDate);
```

## 3. `UrlHelper`

High-performance percent-encoding/decoding:
- `UrlHelper.EncodeURIComponent(string)` / `UrlHelper.EncodeURIComponent(ReadOnlySpan<char>)` — delegates to `UrlEncoder.Default`.
- `UrlHelper.DecodeURIComponent(string)` / `UrlHelper.DecodeURIComponent(ReadOnlySpan<char>)` — SIMD `IndexOf('%')` fast path + `stackalloc byte[256]` lookup table decoding (gracefully passes malformed `%ZZ` sequences through verbatim without throwing).

## 4. SIMD Zero-Copy SSE Parser (`SseEventParser`)

`SseEventParser` uses `PipeReader` + hardware SIMD line/colon scanning, strips UTF-8 BOM, supports `\r\n`/`\r`/`\n`, persists `id` and `retry` across events per the WHATWG SSE spec, avoids `List` allocation on single-line `data:`, and joins multi-line `data:` via zero-copy `ReadOnlySequence<byte>`.

Every event is yielded as **`SseEventResult<T>`** (`readonly struct`: `bool IsSuccess`, `bool IsError`, `T Value`, `Exception? Error`) so a single malformed event or mapper exception never aborts the stream unless the consumer stops (stream/transport I/O errors still propagate). `SseEvent<T>` is a `readonly struct` with `string? Id`, `string? Event`, `TimeSpan? Retry`, and `T Data` (`SseEvent` specializes `Data` to `string`).

### Built-in `ISseDataMapper<out TReturn>` Struct Mappers (Zero Allocation)
- `StringSseDataMapper` (`ISseDataMapper<string>`)
- `JsonNodeSseDataMapper` (`ISseDataMapper<JsonNode?>`)
- `JsonDocumentSseDataMapper` (`ISseDataMapper<JsonDocument>` — caller disposes)
- `JsonTypeInfoSseDataMapper<T>(JsonTypeInfo<T>)` (`ISseDataMapper<T?>` — **Native AOT recommended**; note `T?` return type when calling `ParseEventsAsync<MyDto?, JsonTypeInfoSseDataMapper<MyDto>>`)
- `JsonOptionsSseDataMapper<T>(JsonSerializerOptions)` (`ISseDataMapper<T?>` — reflection fallback)
- `DelegateSseDataMapper<T>(Func<ReadOnlySequence<byte>, T>)` (`ISseDataMapper<T>`)

### Parsing Example (Native AOT)

```csharp
using System.Text.Json.Serialization;
using RestFetch.WebUtilities;

public sealed record ChatChunk(int Index, string Delta);

[JsonSerializable(typeof(ChatChunk))]
public sealed partial class ChatJsonContext: JsonSerializerContext;

// Parse typed SseEvent<ChatChunk?> (includes Id, Event, Retry, Data)
await foreach (var result in SseEventParser.ParseEventsAsync<ChatChunk?, JsonTypeInfoSseDataMapper<ChatChunk>>(
	responseStream,
	new JsonTypeInfoSseDataMapper<ChatChunk>(ChatJsonContext.Default.ChatChunk),
	leaveOpen: false,
	cancellationToken).ConfigureAwait(false)) {
	if (!result.IsSuccess) {
		Console.Error.WriteLine($"Malformed SSE event skipped: {result.Error.Message}");
		continue;
	}

	var evt = result.Value;
	Console.WriteLine($"[{evt.Id}/{evt.Event}] {evt.Data?.Delta}");
}
```

### All `SseEventParser` Entry Points (accept `Stream` or `PipeReader`; `leaveOpen` defaults to `true`)
- `ParseEventsAsync(Stream, [leaveOpen], ct)` -> `IAsyncEnumerable<SseEventResult<SseEvent>>` (string data)
- `ParseEventsAsync<T, TMapper>(Stream/PipeReader, mapper, [leaveOpen], ct)` -> `IAsyncEnumerable<SseEventResult<SseEvent<T>>>`
- `ParseDataAsync<T, TMapper>(Stream/PipeReader, mapper, [leaveOpen], ct)` -> `IAsyncEnumerable<SseEventResult<T>>` (payload only)
- `ParseSseItemsAsync<T, TMapper>(Stream/PipeReader, mapper, [leaveOpen], ct)` -> `IAsyncEnumerable<SseEventResult<SseItem<T>>>` (BCL `System.Net.ServerSentEvents.SseItem<T>`)
