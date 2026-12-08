# RevokeCNCerts Phase 3: Language Runtimes Implementation Plan

> **For agentic workers:** Implement task-by-task using TDD (RED -> GREEN -> Release test 0 warnings -> commit <= 350 business-logic lines). Keep `Core <- Engines <- Adapters <- Cli` strictly acyclic, zero DI container, zero reflection, zero `#if WINDOWS/LINUX`, zero `#pragma warning disable`, and full-trim NativeAOT clean.

**Goal:** Implement Phase 3 (Language Runtimes) per `docs/superpowers/specs/2026-12-08-revokecncerts-design.md` §6.3 (#4, #6, #7), §7 (Phase 3), and `AGENTS.md` Acceptance Criteria IV Phase 3.

---

## Empirical Pre-Implementation Findings (Verified Against Live Runtimes & Source)

1. **Node.js (tested on live `v26.13.1`)**:
   - `--use-system-ca` **appends** OS roots to Node's 118 bundled Mozilla roots (`default: 199`, `CFCA` still trusted!). It does **not** revoke bundled CN roots.
   - `--use-openssl-ca` **replaces** the bundled store (`default: 0`, `CFCA` removed!) and loads `SSL_CERT_FILE` (or Linux system OpenSSL CA bundle). Verified with a live loopback HTTPS server: CA present in `SSL_CERT_FILE` -> `ACCEPTED`; CA absent -> `REJECTED:UNABLE_TO_VERIFY_LEAF_SIGNATURE`.
   - Therefore `NodeJsAdapter` uses `NODE_OPTIONS` += `--use-openssl-ca` + `SSL_CERT_FILE=<managed ca-bundle.pem>` (`PositiveTrustOnly`, reporting `PartiallyProtected` when non-root TLS entries exist).
2. **Bun**:
   - Both `NODE_USE_SYSTEM_CA=1` and `SSL_CERT_FILE` without CLI `--use-openssl-ca` are **additive** to Bun's compiled-in Mozilla CA bundle. `BunAdapter` must never falsely claim `Protected`; it reports `Unsupported` with actionable guidance (`bun --use-openssl-ca` + `SSL_CERT_FILE`).
3. **Zig (inspected `std/crypto/Certificate/Bundle.zig` & `Bundle/macos.zig`)**:
   - Windows `rescanWindows` calls `CertOpenSystemStoreW(NULL, L"ROOT")` only and **ignores `Disallowed`**.
   - macOS `rescanMac` parses `/System/Library/Keychains/SystemRootCertificates.keychain` and `/Library/Keychains/System.keychain` raw files and **ignores Admin Trust Settings (`deny`)**.
   - Linux `rescanLinux` reads `/etc/ssl/certs/ca-certificates.crt` / `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` (`PositiveTrustOnly`).
   - Therefore `runtime-zig` reports `Unsupported` on Windows/macOS and checks the Linux system bundle (`PartiallyProtected`/`Drifted`) on Linux.

---

## Architecture & File Map

```text
src/
├── RevokeCNCerts.Engines/
│   ├── Jvm/
│   │   ├── JksKeyStore.cs                  # Pure BCL JKS v2 binary reader/writer (SHA-1 integrity via IncrementalHash)
│   │   └── JvmCacertsEngine.cs             # keytool primary (PKCS12+JKS) + JksKeyStore fallback, DER archival & restore
│   └── Environment/
│       ├── IEnvironmentStore.cs            # Platform-agnostic managed env-var store contract
│       ├── WindowsEnvironmentStore.cs      # HKCU/HKLM Environment + LibraryImport SendMessageTimeoutW WM_SETTINGCHANGE
│       ├── UnixShellEnvironmentStore.cs    # Managed env.sh + fenced shell rc block + /etc/profile.d + SUDO_USER chown
│       └── EnvVarEngine.cs                 # Non-destructive Set/Remove & flag merge (NODE_OPTIONS preservation)
├── RevokeCNCerts.Adapters/
│   ├── Runtimes/
│   │   ├── RuntimeBundleContext.cs         # On-demand catalog/base-roots.pem & managed ca-bundle.pem paths
│   │   ├── IRuntimeExecutableLocator.cs    # Injectable PATH/version probe for runtimes
│   │   ├── JvmInstallationLocator.cs       # Multi-JDK/JRE discovery (system + sdkman/mise/Homebrew/Scoop/.jdks)
│   │   ├── JvmAdapter.cs                   # runtime-jvm (Mutating, PositiveTrustOnly)
│   │   ├── PythonAdapter.cs                # runtime-python (Mutating, PositiveTrustOnly: REQUESTS_CA_BUNDLE + PIP_CERT)
│   │   ├── NodeJsAdapter.cs                # runtime-nodejs (Mutating, PositiveTrustOnly: NODE_OPTIONS --use-openssl-ca + SSL_CERT_FILE)
│   │   ├── DenoAdapter.cs                  # runtime-deno (Mutating: DENO_TLS_CA_STORE=system + OS store verify)
│   │   ├── BunAdapter.cs                   # runtime-bun (VerifyOnly -> honest Unsupported with --use-openssl-ca guidance)
│   │   └── OsInheritedRuntimeAdapter.cs    # VerifyOnly for runtime-dotnet, runtime-go, runtime-haskell, runtime-zig, runtime-rust-native, runtime-cpp-native
│   └── AdapterRegistry.cs                  # Static registration of Phase 1 + Phase 2 + Phase 3 adapters
├── RevokeCNCerts.Cli/
│   ├── Composition/AppCompositionRoot.cs   # Wire JvmCacertsEngine, EnvVarEngine, RuntimeBundleContext, Phase 3 adapters
│   └── Commands/CommandRunner.cs           # Populate RuntimeBundleContext.BaseRootsPemPath per command
└── RevokeCNCerts.Tests/
    ├── Engines/JvmCacertsEngineTests.cs
    ├── Engines/EnvVarEngineTests.cs
    ├── Adapters/JvmAdapterTests.cs
    ├── Adapters/MutatingRuntimeAdaptersTests.cs
    ├── Adapters/VerifyOnlyRuntimeAdaptersTests.cs
    └── Cli/Phase3CliIntegrationTests.cs
```

---

## Tasks & Review Focus

- **Task 1**: `JksKeyStore` + `JvmCacertsEngine` + unit & real `keytool` tests.
  - *Review Focus*: Original DER archival before removal, allowlist re-import, JKS SHA-1 integrity verification, baseline first-touch + `--raw-baseline`, `SUDO_USER` ownership restore for user JDKs.
- **Task 2**: `JvmInstallationLocator` + `JvmAdapter` + tests.
  - *Review Focus*: Canonical deduplication of symlinks (`jre/lib/security/cacerts` vs `lib/security/cacerts`), accurate `System` vs `User` scope per JDK, `PartiallyProtected` honesty for non-root TLS entries.
- **Task 3**: `EnvVarEngine` + `WindowsEnvironmentStore` + `UnixShellEnvironmentStore` + tests.
  - *Review Focus*: `NODE_OPTIONS` non-destructive flag merge/removal, fenced Unix profile blocks without clobbering user lines, `LibraryImport` NativeAOT safety, `SUDO_USER` ownership.
- **Task 4**: `RuntimeBundleContext`, `IRuntimeExecutableLocator`, `PythonAdapter`, `NodeJsAdapter`, `DenoAdapter`, `BunAdapter` + tests.
  - *Review Focus*: On-demand `CaBundleEngine` materialization from `base-roots.pem`, honest `PartiallyProtected`/`Unsupported`, `Verify` checks BOTH env var AND underlying bundle/OS store.
- **Task 5**: `OsInheritedRuntimeAdapter` (`.NET`, `Go`, `Haskell`, `Zig`, `Rust`, `C/C++`), `AdapterRegistry`, `AppCompositionRoot`, `CommandRunner`, integration tests + full verification & Pro review.
  - *Review Focus*: Honest `Zig` Windows/macOS `Unsupported`, static-linking caveats, 0 Release warnings, 0 NativeAOT IL2xxx/IL3xxx warnings.
