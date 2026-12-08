# Style Conventions

This project does not strictly follow all idiomatic C# style conventions.

Fields are preferred over properties (getters/setters) unless properties are necessary (e.g., for internal mutability).

Indentation uses Tabs rather than 4 or 8 spaces.

Brace style uses K&R rather than Allman.

In all other respects, idiomatic C# conventions apply.

## Exceptions

- Neither runtime code nor source-generated code writes `throw new` on hot paths; instead, always call the corresponding `[DoesNotReturn]` helper method in `RestFetch.Common.ThrowHelper`. This ensures each exception is constructed in one place and keeps hot paths free of exception-construction bloat.
- The sole exception is a bare `throw;` inside a `catch` block: it constructs no exception and merely rethrows the current exception with its original stack trace. **Do not** rewrite it to `ThrowHelper.Throw(exception)`, because Roslyn currently uses `[DoesNotReturn]` for neither definite assignment analysis (`CS0165`) nor "not all code paths return a value" analysis (`CS0161`), which breaks compilation of generated code (verified experimentally).
- `ThrowHelper.Throw(Exception)` uses `ExceptionDispatchInfo.Capture(...).Throw()` internally to preserve the original stack trace.

## Types & Inlining

- Any `class` or `record` without subclasses must be marked `sealed`; `abstract` is reserved strictly for types intended for user derivation (`RestFetchException`, `HttpClientProxyOptions`). Among the 18 generated attributes, only those with subclasses (`HttpMethodAttribute` and the four generic base classes) remain inheritable; all remaining hook attributes are `sealed`.
- Non-virtual runtime methods with fewer than 10 lines and at most one `if` should be annotated with `[MethodImpl(MethodImplOptions.AggressiveInlining)]`; one-shot startup methods (DI extension methods, `Build()`, `Create()`) and virtual/override methods should not be annotated.
- The `ConfigureAwait` `bool` switch represents "whether to preserve the caller's synchronization context", with no semantic inversion: the default `false` emits `.ConfigureAwait(false)`, whereas `true` emits a bare `await x` (without a suffix, semantically equivalent to `.ConfigureAwait(true)`).
