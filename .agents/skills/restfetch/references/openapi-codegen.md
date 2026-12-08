# RestFetch OpenAPI Code Generation Reference

Load this reference when generating Native AOT RestFetch clients from OpenAPI 3.0 / 3.1 (or Swagger 2.0) JSON/YAML specifications via **`rfapi` CLI**, **MSBuild `<RestFetchOpenApi>`**, or the programmatic **`RestFetch.OpenApi`** API.

## 1. CLI Tool (`rfapi`)

Install the RID-specific Native AOT global tool (`win-x64`, `osx-arm64`, `linux-x64`, `linux-arm64`, `any`):

```bash
dotnet tool install -g RestFetch.OpenApi.Cli
```

### Common Commands

```bash
# Generate multi-file client (Models/, Apis/, *JsonContext.RestFetch.g.cs)
rfapi generate -i ./petstore.yaml -o ./Generated -n MyApp.Clients.Petstore --clean

# Generate minimal trimmed slice from a huge remote spec (tag/path filtering + DTO tree-shaking)
rfapi generate \
  -i https://api.example.com/openapi.yaml \
  -H "Authorization: Bearer ${API_TOKEN}" \
  -o ./Generated/Pets \
  -n MyApp.Clients.Pets \
  --include-tag Pets \
  --no-unused-schemas \
  --clean

# Initialize multi-client config rfapi.json (supports JSONC comments & trailing commas)
rfapi init
rfapi generate                 # generates all clients in ./rfapi.json
rfapi generate --client pets   # generates only the named client

# Shell completion (bash | zsh | fish | powershell)
rfapi completion bash
```

### `rfapi.json` Config Example

```jsonc
{
  "clients": [
    {
      "name": "petstore",
      "input": "./openapi.yaml",
      "output": "./Generated/Petstore",
      "namespace": "MyApp.Clients.Petstore",
      "includeTags": ["Pets"],
      "excludePaths": ["/internal/*"],
      "includeUnusedSchemas": false,
      "useCSharp15Unions": true,
      "returnApiResponse": false,
      "clean": true,
      "strict": false,
      "headers": {
        "Authorization": "Bearer ${API_TOKEN}"
      }
    }
  ]
}
```

### Key `rfapi generate` Flags
| Flag | Config Key | Default | Purpose |
|---|---|---|---|
| `-i, --input <path-or-url>` | `input` | `./rfapi.json` | Local `.json`/`.yaml`/`.yml` or `http(s)://` URL |
| `-c, --config <path>` | — | `./rfapi.json` | Explicit config file path |
| `--client <name>` | — | All | Filter clients from `rfapi.json` (repeatable/comma-separated) |
| `-o, --output <dir>` | `output` | `./Generated` | Output directory |
| `-n, --namespace <ns>` | `namespace` | `RestFetch.Generated` | Generated C# namespace |
| `--context-name <name>` | `contextName` | Derived from `info.title` | Custom `JsonSerializerContext` class name |
| `--default-group <name>` | `defaultGroup` | `Default` | Default API group name for untagged operations |
| `--accessibility <mod>` | `accessibility` | `public` | `public` or `internal` |
| `-H, --header <k:v>` | `headers` | — | HTTP header for remote URLs (`${ENV_VAR}` expanded) |
| `--include-tag` / `--exclude-tag` | `includeTags` / `excludeTags` | All / None | Case-insensitive tag filter (`exclude` wins) |
| `--include-path` / `--exclude-path` | `includePaths` / `excludePaths` | All / None | Glob filter (`*`, `?`; `exclude` wins) |
| `--no-unused-schemas` | `includeUnusedSchemas: false` | `true` | Tree-shake unreferenced `components.schemas` |
| `--single-file` | `singleFile` | `false` | Emit single `.RestFetch.g.cs` file |
| `--no-tag-grouping` | `groupByTag: false` | `true` | Merge all endpoints into one API class |
| `--immutable-collections` | `immutableCollections` | `false` | Emit `IReadOnlyList<T>` instead of `List<T>` |
| `--no-csharp15-unions` | `useCSharp15Unions: false` | `true` | Fall back untagged unions to `JsonNode` |
| `--return-api-response` | `returnApiResponse` | `false` | Wrap JSON/text returns in `Task<ApiResponse<T?>>` (leaves SSE/`Stream` unchanged) |
| `--no-base-address` | `emitBaseAddress: false` | `true` | Omit static `[BaseAddress]` |
| `--no-xml-docs` | `emitXmlDocs: false` | `true` | Omit XML docs |
| `--include-nulls` | `ignoreNullValuesWhenWriting: false` | `true` | Omit `WhenWritingNull` |
| `--clean` | `clean` | `false` | Delete old `*.RestFetch.g.cs` before writing (preserves hand-written `.cs`; skipped if parse fails) |
| `--strict` | `strict` | `false` | Exit code `2` on any `Warning` diagnostic (`0` = ok, `1` = error) |

---

## 2. MSBuild Pre-Compile Incremental Integration (`RestFetch.OpenApi`)

No CLI required—generates into `$(IntermediateOutputPath)RestFetch.OpenApi/<OutputSubDir>/` before `CoreCompile`, feeding directly into `RestFetch.SourceGenerator` and `System.Text.Json` source generation with full incremental build & `dotnet clean` support:

```xml
<ItemGroup>
  <PackageReference Include="RestFetch.Core" Version="0.3.0" />
  <PackageReference Include="RestFetch.OpenApi" Version="0.3.0" PrivateAssets="all" />
</ItemGroup>

<ItemGroup>
  <RestFetchOpenApi Include="openapi.yaml"
                    Namespace="MyApp.Clients.Petstore"
                    IncludeTags="Pets;Orders"
                    ExcludePaths="/internal/*"
                    IncludeUnusedSchemas="false"
                    UseCSharp15Unions="true"
                    ReturnApiResponse="false"
                    Strict="false" />
</ItemGroup>
```

- For multiple specs with the same filename (e.g., `v1/openapi.yaml` and `v2/openapi.yaml`), set distinct `OutputSubDir` metadata on each `<RestFetchOpenApi>` item.
- Metadata lists (`IncludeTags`, `ExcludeTags`, `IncludePaths`, `ExcludePaths`) accept `;` or `,` separators.
- Disable globally with `<EnableRestFetchOpenApiGeneration>false</EnableRestFetchOpenApiGeneration>`.

---

## 3. Programmatic API (`OpenApiCodeGenerator`)

```csharp
using RestFetch.OpenApi;

var result = OpenApiCodeGenerator.Generate(File.ReadAllText("openapi.yaml"), new OpenApiGeneratorOptions {
	Namespace = "MyApp.Clients.Petstore",
	IncludeTags = ["Pets"],
	IncludeUnusedSchemas = false,
	UseCSharp15Unions = true
});

if (!result.HasErrors) {
	foreach (var file in result.Files) {
		// file.RelativePath, file.Content
	}
}
```

---

## 4. Generated Patterns, C# 15 `union`, and Customization

### Customizing Generated APIs with Companion `partial` Files
Every generated API group is a `sealed partial class` (e.g., `PetsApi.RestFetch.g.cs`). Add headers, retries, timeouts, or hooks in a hand-written companion file (do **not** repeat `: IRestFetchApi<...>`):

```csharp
namespace MyApp.Clients.Petstore;

[RestFetch.Header("User-Agent", "MyApp/1.0")]
[RestFetch.Retry(MaxRetryAttempts = 3, Delay = 0.5)]
[RestFetch.BeforeSend<BearerAuthHook>]
public sealed partial class PetsApi;
```
`rfapi generate --clean` deletes only `*.RestFetch.g.cs` and never touches your hand-written `.cs` files.

### Schema & Media-Type Mappings
- **`allOf` composition**: flattened into a single `sealed record`.
- **`discriminator` polymorphism (`oneOf`/`anyOf`/`allOf`)**: emits `[JsonPolymorphic]` / `[JsonDerivedType]` abstract base `record` + derived `sealed record`s. Duplicate discriminator values (which would trigger `SYSLIB1242`) safely fall back to union or `JsonNode`.
- **Untagged `oneOf`/`anyOf` & OpenAPI 3.1 multi-type schemas**: emits **C# 15 `union`** (`UseCSharp15Unions = true`). Multi-object unions automatically attach `[JsonUnion(TypeClassifier = typeof(JsonUnionTypeStructuralClassifier))]`. Structurally shadowed objects, colliding JSON tokens (`integer | number`), or string-enum union cases automatically fall back to `JsonNode` with `RFOPEN002`.
- **`text/event-stream` (SSE)**: emits `IAsyncEnumerable<SseEvent<T?>>` with `JsonContext`.
- **`multipart/form-data`**: emits `[Body<RequestBodySerializer.MultipartFormData>] RestFetchFileInfo[]`. Construct items with `new RestFetchFileInfo(name: "file", fileName: fi.Name, file: fi, contentType: "image/png")` or `new RestFetchFileInfo(fi, contentType: "image/png")`.
- **Zero method overloads**: duplicate `operationId`s get numeric suffixes (`GetOrders2Async`) so `RF0027` never triggers.
- **`readOnly` / `writeOnly` required properties**: downgraded to optional nullable properties so request construction and response deserialization never fail.

### OpenAPI Diagnostics (`RFOPEN001`–`RFOPEN007`)
| Code | Default Severity | Meaning |
|---|---|---|
| `RFOPEN001` | Error (or Warning if usable doc has spec lint issues) | OpenAPI parse/lint error |
| `RFOPEN002` | Warning | Complex/ambiguous schema or unresolved `$ref` fell back to `JsonNode` |
| `RFOPEN003` | Warning | Unsupported media type (skipped body or `Task<string>` fallback) |
| `RFOPEN004` | Warning | Deeply nested/unstructured object query param skipped (flat single-level object query params are flattened automatically) |
| `RFOPEN005` | Warning | `in: cookie` param skipped (RestFetch disables implicit cookie jars by default) |
| `RFOPEN006` | Info | Missing `servers` or unexpanded server template variable; `[BaseAddress]` omitted |
| `RFOPEN007` | Warning | Non-standard HTTP verb skipped |
