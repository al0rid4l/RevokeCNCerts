# Use Pure DI and Raw Microsoft.Data.Sqlite Under .NET NativeAOT

RevokeCNCerts is a short-lived, privileged CLI compiled with `.NET NativeAOT` (`TrimMode=full`, `JsonSerializerIsReflectionEnabledByDefault=false`). We use pure constructor injection wired in a static composition root rather than a DI container, and raw `Microsoft.Data.Sqlite` (`SqliteCommand`/`SqliteDataReader`) rather than EF Core or Dapper for NSS `cert9.db`/`key4.db` access.

## Considered Options

- **Microsoft.Extensions.DependencyInjection**: Adds trimming/reflection surface and binary size for a small static graph of ~10 engines and 25 adapters with no HTTP request scopes.
- **EF Core / Dapper**: EF Core adds substantial NativeAOT size/limitations; classic Dapper relies on runtime IL emit (AOT-incompatible); and NSS `cert9.db` stores PKCS#11 integer/BLOB columns (`a0`, `a81`, `a101`) that do not map cleanly to an ORM model.

## Consequences

- Zero reflection across the entire solution and minimal third-party supply-chain surface.
- Adding a new adapter requires one explicit line in the static `AdapterRegistry`.
