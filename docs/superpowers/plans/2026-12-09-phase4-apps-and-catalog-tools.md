# RevokeCNCerts Phase 4: Common Software & Catalog Tooling Implementation Plan

> **For agentic workers:** Implement task-by-task using TDD (RED -> GREEN -> Release test 0 warnings -> commit <= 350 business-logic lines). Maintain acyclic `Core <- Engines <- Adapters <- Cli`, Pure DI static composition, zero reflection, zero `#if WINDOWS/LINUX`, zero `#pragma warning disable`, and full-trim NativeAOT compatibility.

**Goal:** Implement Phase 4 (Common Software adapters + `tools/` signed CCADB catalog generator) per `docs/superpowers/specs/2026-12-08-revokecncerts-design.md` §5 & §7 (Phase 4) and `AGENTS.md` Acceptance Criteria IV Phase 4.

---

## Architecture & File Map

```text
src/
├── RevokeCNCerts.Adapters/
│   ├── Apps/
│   │   ├── ThunderbirdProfileLocator.cs    # Discovers Thunderbird profiles (native + Snap + Flatpak + SUDO_USER)
│   │   ├── ThunderbirdAdapter.cs           # app-thunderbird (Mutating, ExplicitDistrust, reuses NssEngine)
│   │   ├── GitAdapter.cs                   # app-git (Windows: Mutating http.sslBackend=schannel; Unix: VerifyOnly)
│   │   ├── Msys2InstallationLocator.cs     # Discovers MSYS2 roots (MSYS2_ROOT, C:\msys64, Scoop, PATH)
│   │   ├── Msys2Adapter.cs                 # app-msys2 (Windows Mutating, ExplicitDistrust, reuses LinuxPkiEngine p11-kit)
│   │   ├── ContainerHostAdapter.cs         # app-docker-host & app-flatpak-host (Linux host VerifyOnly)
│   │   ├── JetBrainsInstallationLocator.cs # Discovers JetBrains IDEs / Toolbox / Android Studio jbr cacerts
│   │   └── JetBrainsAdapter.cs             # app-jetbrains (Mutating, PositiveTrustOnly, reuses JvmCacertsEngine)
│   └── AdapterRegistry.cs                  # Static registration of Phase 1–4 adapters
├── RevokeCNCerts.Cli/
│   └── Composition/AppCompositionRoot.cs   # Wire Phase 4 adapters statically
└── RevokeCNCerts.Tests/
    ├── Adapters/ThunderbirdAndGitAdapterTests.cs
    ├── Adapters/Msys2AndContainerHostAdapterTests.cs
    ├── Adapters/JetBrainsAdapterTests.cs
    ├── Cli/Phase4CliIntegrationTests.cs
    └── Tools/CatalogBuilderToolTests.cs
tools/
├── BuildCatalog.cs                         # .NET 11 file-based app: Mozilla CCADB PEM CSVs (Country + Owner + spki_sha256) -> signed catalog + catalog.zip
├── CcadbRules.cs                           # ASN.1 DER country extractor, word-boundary owner rules, RFC 4180 CSV reader
├── GenerateSigningKey.cs                   # .NET 11 file-based app: pure BCL NIST P-256 ECDSA keypair generator
└── README.md                               # Maintainer workflow & self-hosted signing guide
```

> **Post-implementation note:** `tools/` was initially drafted in Python + OpenSSL CLI and subsequently migrated to zero-dependency `.NET 11` File-Based C# Apps (`BuildCatalog.cs`, `CcadbRules.cs`, `GenerateSigningKey.cs`) consuming Mozilla's three live PEM CSV endpoints (`Included`, `Removed`, `PublicAllIntermediate`) and emitting `catalog.zip` for flat GitHub Releases (`catalog-latest`).

---

## Tasks & Review Focus

- **Task 1**: `ThunderbirdProfileLocator`, `ThunderbirdAdapter`, `GitAdapter` + unit tests.
  - *Review Focus*: Thunderbird `PrimaryPasswordLocked` honesty & pre-existing cert preservation via `NssEngine`; Windows Git `http.sslBackend=schannel` archival/restore & OS `Disallowed` cross-check; Unix Git `VerifyOnly`.
- **Task 2**: `Msys2InstallationLocator`, `Msys2Adapter`, `ContainerHostAdapter` (`app-docker-host`, `app-flatpak-host`) + unit tests.
  - *Review Focus*: MSYS2 `.p11-kit` reuse of `LinuxPkiEngine` + `update-ca-trust` execution via MSYS2 `bash.exe`; Docker/Flatpak strictly Linux host `VerifyOnly` with explicit sandbox/VM exclusions.
- **Task 3**: `JetBrainsInstallationLocator`, `JetBrainsAdapter`, `AdapterRegistry`, `AppCompositionRoot` + unit & CLI integration tests.
  - *Review Focus*: JetBrains Toolbox 1.x/2.x & Android Studio fixture discovery, symlink deduplication preserving sibling `keytool`, `PositiveTrustOnly` `PartiallyProtected` honesty, static registration.
- **Task 4**: `tools/build_catalog.py`, `tools/generate_signing_key.py`, `tools/README.md` + C# E2E interop test (`CatalogBuilderToolTests`).
  - *Review Focus*: Country + Owner + `spki_sha256` cross-signed CA correlation, strict Taiwan (`C=TW`) exclusion, exact `CoreJsonContext` snake_case schema, ECDSA P-256 RFC 3279 DER signature verified by `CatalogSignatureVerifier`.
