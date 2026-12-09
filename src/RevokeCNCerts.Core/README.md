# RevokeCNCerts.Core

Core domain models, external signed catalog loader/updater (`catalog.zip` + ECDSA P-256 offline verification + anti-downgrade), policy selector, ownership ledger (`state.json`), baseline backup manager, and `ITargetAdapter` orchestration contracts for [RevokeCNCerts](https://github.com/al0rid4l/RevokeCNCerts).

- Fully NativeAOT & full-trim compatible (`IsAotCompatible=true`, `IsTrimmable=true`, source-generated `System.Text.Json`).
- See the main [RevokeCNCerts README](https://github.com/al0rid4l/RevokeCNCerts#readme) for CLI usage and architecture documentation.
