# RevokeCNCerts Phase 1 (Core + OS Adapters + CLI) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver a working, NativeAOT-compiled v0.1 CLI (`revokecncerts`) covering the complete Core domain (external signed catalog with key rotation, orthogonal policy/allowlist/expiration filtering, `config.json` single policy source + `state.json` ownership ledger reconciliation, one-click logical `Baseline Restore` + `baseline/` fallback, online `db update`), Phase 1 OS engines & adapters (Windows, macOS, Linux, NixOS), lightweight native scheduler, and dual-mode CLI/TUI.

**Architecture:** Layered 5-project C# `.NET 11` NativeAOT solution with strict acyclic dependencies (`Core` ← `Engines` ← `Adapters` ← `Cli`, plus `Tests`). Pure constructor injection (no DI container) wired in a static `AppCompositionRoot`; zero reflection (`System.Text.Json` Source Generators + static `AdapterRegistry`). Subsequent milestones (Phase 2 Browsers + `NssEngine`, Phase 3 Language Runtimes + `JvmCacertsEngine`, Phase 4 Common Software + `tools/` CCADB catalog generator) will each have their own focused plan building directly on these contracts.

**Tech Stack:** C# / `.NET 11.0` (`PublishAot=true`, `TrimMode=full`, `InvariantGlobalization=true`), .NET BCL (`System.Security.Cryptography`, `X509Store`, `System.Text.Json` Source Gen, `System.Xml.Linq`), `RestFetch.Core` (0.3.0), `XenoAtom.CommandLine` (2.1.0), `XenoAtom.Terminal.UI` (3.12.0), `xunit.v3` (4.0.4).

**Spec:** [docs/superpowers/specs/2026-12-08-revokecncerts-design.md](file:///c:/Codes/RevokeCNCerts/docs/superpowers/specs/2026-12-08-revokecncerts-design.md) · **Glossary:** [GLOSSARY.md](file:///c:/Codes/RevokeCNCerts/GLOSSARY.md) · **ADRs:** `docs/adr/0001..0005`

## Global Constraints

- **Target framework & AOT:** `net11.0`, `IsAotCompatible=true`, `IsTrimmable=true`, `JsonSerializerIsReflectionEnabledByDefault=false`, `TrimMode=full`, `InvariantGlobalization=true`; zero runtime reflection scanning; all JSON uses `JsonSerializerContext` source generators; all dates ISO-8601 UTC (`CultureInfo.InvariantCulture`), all identifier comparisons `StringComparison.Ordinal` / `OrdinalIgnoreCase`.
- **Code style (`.editorconfig` & `Directory.Build.props`):** `indent_style=tab`, `tab_width=2`, `end_of_line=lf`, `insert_final_newline=false`, `csharp_style_namespace_declarations=file_scoped`, `dotnet_sort_system_directives_first=true`, `dotnet_style_readonly_field=true:warning`, `EnforceCodeStyleInBuild=true`, Release `TreatWarningsAsErrors=true`.
- **Platform guards:** Use `OperatingSystem.IsWindows()` / `IsLinux()` / `IsMacOS()` and `[SupportedOSPlatform(...)]` (no `#if WINDOWS` / `#if LINUX` macros).
- **No DI container / No ORM:** Pure constructor DI only; no `Microsoft.Extensions.DependencyInjection`, EF Core, or Dapper.
- **No Mainland commercial software in tests:** All TLS/code-signing tests dynamically generate ephemeral X.509 certificates via BCL `CertificateRequest` and clean up after themselves.
- **Commit budget (`AGENTS.md`):** Target 250–350 lines of business code per commit, strictly ≤ 500 lines (excluding catalog data, lockfiles, generated files); Conventional Commits format; verify `dotnet build` and `dotnet test` before every commit. *(Note: user's global git has `commit.gpgsign=true`; if interactive GPG pinentry blocks automated commits, report clearly to user instead of using `--no-gpg-sign`.)*
- **Exit codes:** `0` = OK / `Protected` / `Inherited` / `PartiallyProtected`; `1` = runtime/IO/validation error; `2` = `verify` detected `Drifted`; `3` = insufficient privileges for requested scope.
- **Regions & Categories:** Regions strictly `cn`, `hk_mo`, `global_malicious` (Taiwan `C=TW` permanently excluded). Categories: `root_ca`, `cross_signed_ca`, `intermediate_ca`, `local_ca`, `org_tls`, `code_signing` (`tier: intrusive | bigtech`).

## Review Focus

1. **Tampered PEM / mismatched SHA-256 or injected Taiwan (`C=TW`) cert in catalog or `db update`:** Must fail closed before mutating local catalog or any trust store, leaving existing `catalog/` untouched (pinned in Task 2 & Task 3).
2. **Non-elevated `apply --scope system` vs non-elevated `verify`:** `apply` requiring elevation exits with code `3` and performs zero writes; `verify` reads system and user state read-only and exits `0` or `2` without requiring elevation (pinned in Task 5 & Task 10).
3. **`sudo` ownership preservation (`SUDO_USER`) on Linux/macOS:** User-scope config/state/bundle paths resolve to `SUDO_USER`'s home and invoke `IFileOwnershipRestorer` so files never become `root:root` (pinned in Task 4 & Task 8).
4. **Pre-existing user/OS distrust entries during `ToRemove` reconciliation or `restore`:** Entries not recorded in `state.json` `OwnedEntries` must never be removed from `Disallowed` / Trust Settings / blacklists (pinned in Task 5 & Task 7).
5. **User-modified file conflict during `--raw-baseline` restore & scheduled sync resurrection:** `--raw-baseline` restore without `--force` aborts if a file's SHA-256 differs from post-apply hash (Task 4); default logical `restore` preserves unrelated post-apply user/OS edits AND automatically removes any installed scheduled sync task so it never silently re-applies next week (Task 5 & Task 10).

---

## File Structure Overview (Phase 1)

```text
src/
├── RevokeCNCerts.Core/
│   ├── Models/
│   │   ├── CatalogModels.cs          # CertRegion, CertCategory, CertSeverity, CodeSigningTier, CertEntry, PresetDefinition, CatalogIndex, ReleaseManifest
│   │   ├── ConfigModels.cs           # UserConfig, AllowlistConfig, DesiredPolicy, CodeSigningMode, TargetScope
│   │   ├── AdapterModels.cs          # TargetCategory, TargetMode, TrustStoreModel, VerifyStatus, ExitCodes, TargetInstance, TargetPlan, ApplyResult, VerifyResult
│   │   └── StateModels.cs            # OwnedLedger, AdapterLedgerEntry, ArchivedCert, BaselineManifest, BaselineFileRecord
│   ├── Serialization/
│   │   └── CoreJsonContext.cs        # [JsonSerializable] AOT Source Generator context
│   ├── Crypto/
│   │   ├── X509CertificateHelper.cs  # PEM/DER load, SHA-256, SHA-1, SPKI SHA-256, Base64 DER, Subject C=TW check
│   │   └── CatalogSignatureVerifier.cs # ECDSA P-256 multi-key (key_id) offline verification + monotonic serial anti-downgrade
│   ├── Catalog/
│   │   ├── CatalogLoader.cs          # Load & verify index.json + checksums.sha256 + PEM DER hashes + highest-serial resolver
│   │   ├── RevocationSelector.cs     # Orthogonal preset + switches + expiration/timestamp rule + platform + allowlist filtering
│   │   ├── ICatalogHttpClient.cs     # HTTP abstraction for db update
│   │   └── CatalogUpdater.cs         # Stage, verify signature/serial/hashes, atomic swap with catalog.prev
│   ├── Storage/
│   │   ├── IFileOwnershipRestorer.cs # SUDO_USER chown abstraction
│   │   ├── PathLayout.cs             # System/user path resolution (Win/macOS/Linux + SUDO_USER)
│   │   ├── ConfigStore.cs            # Single source of truth config.json + allowlist union helper
│   │   ├── StateLedgerStore.cs       # Machine-only state.json (OwnedEntries + ArchivedCert + sync metadata)
│   │   └── BaselineBackupManager.cs  # First-touch baseline/ raw copy + SHA-256 conflict-checked --raw-baseline fallback
│   └── Orchestration/
│       ├── ITargetAdapter.cs         # Unified adapter contract
│       ├── IPrivilegeChecker.cs      # Elevation detection abstraction
│       └── RevocationOrchestrator.cs # Detect -> Plan -> Apply -> Verify -> Restore pipeline
├── RevokeCNCerts.Engines/
│   ├── Process/
│   │   ├── IProcessRunner.cs         # Subprocess abstraction + ProcessResult
│   │   └── ProcessRunner.cs          # Production System.Diagnostics.Process runner
│   ├── Bundle/
│   │   └── CaBundleEngine.cs         # Offline base-roots.pem / distro bundle subtraction -> ca-bundle.pem
│   ├── Declarative/
│   │   └── DeclarativeGeneratorEngine.cs # NixOS .nix module, Linux Chromium JSON, env snippets
│   ├── Windows/
│   │   ├── IWindowsCertificateStore.cs
│   │   ├── IWindowsCodeSigningPolicyProvider.cs
│   │   └── WindowsStoreEngine.cs     # LocalMachine/CurrentUser Disallowed + extension seam
│   ├── Darwin/
│   │   └── MacOsTrustEngine.cs       # /usr/bin/security Admin Trust Settings + XML .plist merge
│   ├── Linux/
│   │   └── LinuxPkiEngine.cs         # p11-kit (.p11-kit SPKI+cert) & Debian ca-certificates.conf
│   └── Schedule/
│       ├── IScheduleEngine.cs
│       └── NativeScheduleEngine.cs   # Windows Task Scheduler / systemd timer / launchd / NixOS guidance
├── RevokeCNCerts.Adapters/
│   ├── Os/
│   │   ├── WindowsOsAdapter.cs
│   │   ├── MacOsOsAdapter.cs
│   │   ├── LinuxOsAdapter.cs
│   │   └── NixOsAdapter.cs
│   └── AdapterRegistry.cs            # AOT-safe static registry
├── RevokeCNCerts.Cli/
│   ├── Composition/
│   │   ├── RestFetchCatalogHttpClient.cs # RestFetch.Core adapter for ICatalogHttpClient
│   │   └── AppCompositionRoot.cs     # Pure DI composition root
│   ├── Commands/
│   │   ├── CommandRunner.cs          # Command handlers (plan/apply/sync/verify/restore/db/schedule/export)
│   │   └── CommandLineFactory.cs     # XenoAtom.CommandLine command tree
│   ├── Ui/
│   │   └── InteractiveWizard.cs      # XenoAtom.Terminal.UI guided setup wizard
│   └── Program.cs
└── RevokeCNCerts.Tests/
    ├── TestHelpers/
    │   └── EphemeralCertFactory.cs   # Pure BCL CertificateRequest factory for CA/cross-sign/code-signing/TW test certs
    ├── Core/ ...
    ├── Engines/ ...
    ├── Adapters/ ...
    └── Cli/ ...
```

---

### Task 1: Domain Models, Enums & AOT JSON Context

**Files:**
- Delete: `src/RevokeCNCerts.Core/Program.cs`, `src/RevokeCNCerts.Engines/Program.cs`, `src/RevokeCNCerts.Adapters/Program.cs`
- Create: `src/RevokeCNCerts.Core/Models/CatalogModels.cs`
- Create: `src/RevokeCNCerts.Core/Models/ConfigModels.cs`
- Create: `src/RevokeCNCerts.Core/Models/AdapterModels.cs`
- Create: `src/RevokeCNCerts.Core/Models/StateModels.cs`
- Create: `src/RevokeCNCerts.Core/Serialization/CoreJsonContext.cs`
- Test: `src/RevokeCNCerts.Tests/Core/CoreJsonContextTests.cs`

**Interfaces:**
- Consumes: none
- Produces:
  - `enum CertRegion { Cn, HkMo, GlobalMalicious }`
  - `enum CertCategory { RootCa, CrossSignedCa, IntermediateCa, LocalCa, OrgTls, CodeSigning }`
  - `enum CertSeverity { High, Medium, Low }`
  - `enum CodeSigningTier { Intrusive, BigTech }`
  - `enum TargetScope { All, System, User }`
  - `enum TargetCategory { Os, Browser, Runtime, App }`
  - `enum TargetMode { Mutating, VerifyOnly, DeclarativeExport }`
  - `enum TrustStoreModel { ExplicitDistrust, PositiveTrustOnly }`
  - `enum VerifyStatus { Protected, Inherited, PartiallyProtected, Drifted, NotInstalled, Unsupported }`
  - `static class ExitCodes { Ok = 0, Error = 1, Drifted = 2, ElevationRequired = 3 }`
  - `enum CodeSigningMode { None, Intrusive, All }`
  - Records: `CertEntry`, `PresetDefinition`, `CatalogIndex`, `ReleaseManifest` (includes `KeyId`), `AllowlistConfig`, `UserConfig`, `DesiredPolicy`, `TargetInstance`, `TargetPlan`, `ApplyResult`, `VerifyResult`, `OwnedLedger`, `AdapterLedgerEntry`, `ArchivedCert`, `BaselineFileRecord`, `BaselineManifest`
  - `CoreJsonContext : JsonSerializerContext` with `snake_case` naming and camel/snake enum converters (`cn`, `hk_mo`, `global_malicious`, `root_ca`, `cross_signed_ca`, `intermediate_ca`, `local_ca`, `org_tls`, `code_signing`, `intrusive`, `bigtech`)

- [ ] **Step 1: Remove template `Program.cs` from Library projects & write failing serialization test**

Remove `src/RevokeCNCerts.Core/Program.cs`, `src/RevokeCNCerts.Engines/Program.cs`, and `src/RevokeCNCerts.Adapters/Program.cs`.
Create `src/RevokeCNCerts.Tests/Core/CoreJsonContextTests.cs`:

```csharp
using System.Text.Json;

using RevokeCNCerts.Core.Models;
using RevokeCNCerts.Core.Serialization;

using Xunit;

namespace RevokeCNCerts.Tests.Core;

public sealed class CoreJsonContextTests
{
	[Fact]
	public void CatalogIndex_RoundTrips_UsingSourceGeneratedContext()
	{
		var index = new CatalogIndex(
			SchemaVersion: 1,
			Serial: 42,
			Presets: new Dictionary<string, PresetDefinition>(StringComparer.Ordinal)
			{
				["balanced"] = new(
					[CertRegion.Cn, CertRegion.GlobalMalicious],
					[CertCategory.RootCa, CertCategory.CrossSignedCa, CertCategory.IntermediateCa, CertCategory.OrgTls, CertCategory.CodeSigning],
					[CodeSigningTier.Intrusive])
			},
			Entries:
			[
				new CertEntry(
					Id: "cn-cfca-ev-root",
					Name: "CFCA EV ROOT",
					Org: "China Financial Certification Authority",
					Sha256: new string('a', 64),
					Sha1: new string('b', 40),
					SpkiSha256: new string('c', 64),
					Region: CertRegion.Cn,
					Category: CertCategory.RootCa,
					Severity: CertSeverity.High,
					Tier: null,
					Platforms: ["all"],
					NotBefore: DateTimeOffset.Parse("2012-08-08T03:07:01Z"),
					NotAfter: DateTimeOffset.Parse("2029-12-31T03:07:01Z"),
					CertPath: "certs/" + new string('a', 64) + ".pem",
					Source: "CCADB",
					Notes: "Active root")
			]);

		var json = JsonSerializer.Serialize(index, CoreJsonContext.Default.CatalogIndex);
		Assert.Contains("\"hk_mo\"", JsonSerializer.Serialize(CertRegion.HkMo, CoreJsonContext.Default.CertRegion), StringComparison.Ordinal);
		Assert.Contains("\"cross_signed_ca\"", json, StringComparison.Ordinal);

		var restored = JsonSerializer.Deserialize(json, CoreJsonContext.Default.CatalogIndex);
		Assert.NotNull(restored);
		Assert.Equal(42, restored.Serial);
		Assert.Single(restored.Entries);
		Assert.Equal("cn-cfca-ev-root", restored.Entries[0].Id);
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter CoreJsonContextTests`
Expected: FAIL (missing `RevokeCNCerts.Core.Models` and `CoreJsonContext` types).

- [ ] **Step 3: Implement domain model files and `CoreJsonContext`**

Create the 4 model files (`CatalogModels.cs`, `ConfigModels.cs`, `AdapterModels.cs`, `StateModels.cs`) with immutable `sealed record` types and enums using `[JsonStringEnumMemberName(...)]` (built into .NET 9+/11 `System.Text.Json`) so all JSON enum wire names match the spec verbatim (`cn`, `hk_mo`, `global_malicious`, `root_ca`, `cross_signed_ca`, `intermediate_ca`, `local_ca`, `org_tls`, `code_signing`, `intrusive`, `bigtech`).
Implement `CoreJsonContext` with `[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower, WriteIndented = true, UseStringEnumConverter = true)]` and `[JsonSerializable]` for all top-level and nested serialized types.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter CoreJsonContextTests`
Expected: PASS (1 passed, 0 warnings).

- [ ] **Step 5: Commit**

```bash
git add src/RevokeCNCerts.Core src/RevokeCNCerts.Engines src/RevokeCNCerts.Adapters src/RevokeCNCerts.Tests
git commit -m "feat(core): add domain models and AOT JSON serialization context"
```

---

### Task 2: X.509 Certificate Helper, Catalog Integrity Loader & Multi-Dimensional Selector

**Files:**
- Create: `src/RevokeCNCerts.Core/Crypto/X509CertificateHelper.cs`
- Create: `src/RevokeCNCerts.Core/Catalog/CatalogLoader.cs`
- Create: `src/RevokeCNCerts.Core/Catalog/RevocationSelector.cs`
- Create: `src/RevokeCNCerts.Tests/TestHelpers/EphemeralCertFactory.cs`
- Test: `src/RevokeCNCerts.Tests/Core/CatalogLoaderTests.cs`
- Test: `src/RevokeCNCerts.Tests/Core/RevocationSelectorTests.cs`

**Interfaces:**
- Consumes: Task 1 models & `CoreJsonContext`
- Produces:
  - `static class X509CertificateHelper`:
    - `LoadedCertificate LoadPem(string pemText)` -> `sealed record LoadedCertificate(byte[] RawDer, string Sha256, string Sha1, string SpkiSha256, string Base64Der, string Subject, string Issuer, DateTimeOffset NotBefore, DateTimeOffset NotAfter, bool IsTaiwanSubject)`
    - `IReadOnlyList<LoadedCertificate> LoadPemBundle(string pemBundleText)`
    - `string ExportPem(byte[] rawDer)`
  - `sealed record LoadedCertEntry(CertEntry Metadata, LoadedCertificate Certificate)`
  - `sealed record LoadedCatalog(CatalogIndex Index, IReadOnlyList<LoadedCertEntry> Entries, string BaseRootsPemPath)`
  - `sealed class CatalogLoader`:
    - `LoadedCatalog LoadAndVerify(string catalogDir)` (throws `CatalogIntegrityException` on missing file, `checksums.sha256` mismatch, PEM DER SHA-256 mismatch, path traversal outside `catalogDir`, or `IsTaiwanSubject == true`)
    - `LoadedCatalog ResolveHighestValidCatalog(string? explicitCatalogDir, string? configCatalogDir, IReadOnlyList<string> candidateDirs)` (priority: `--catalog` > `config.json` `catalog_path` > highest valid `serial` across `{system, user, binary-sibling}`)
  - `sealed class RevocationSelector`: `IReadOnlyList<LoadedCertEntry> Select(LoadedCatalog catalog, DesiredPolicy policy, AllowlistConfig allowlist, string platformKey, DateTimeOffset utcNow)` (expands `Preset` into orthogonal fields, applies overrides, never skips expired `code_signing` or `severity: high` / `global_malicious`, skips expired `medium`/`low` TLS certs unless `policy.IncludeExpired`)

- [ ] **Step 1: Create `EphemeralCertFactory` and write failing tests (including Review Focus #1)**

Create `src/RevokeCNCerts.Tests/TestHelpers/EphemeralCertFactory.cs` generating ephemeral RSA-2048/ECDSA-P256 root CAs, cross-signed CAs (same key pair, different issuer), code-signing leaf certs, and a `C=TW` test cert via BCL `CertificateRequest`.
Create `CatalogLoaderTests.cs` testing:
- Valid catalog loads and extracts `Sha256`, `SpkiSha256`, `Base64Der`.
- Tampered PEM byte (mismatching `checksums.sha256` or `index.json` `sha256`) throws `CatalogIntegrityException` (Review Focus #1).
- Injected `C=TW` Taiwan certificate in catalog throws `CatalogIntegrityException` (spec Non-Goal / Review Focus #1).
- Relative `cert_path` containing `..` throws `CatalogIntegrityException`.
Create `RevocationSelectorTests.cs` testing:
- `balanced` selects `cn` (`root_ca`, `cross_signed_ca`, `intermediate_ca`, `org_tls`, `code_signing:intrusive` on Windows only) + `global_malicious`; excludes `hk_mo`, `local_ca`, `code_signing:bigtech`, and excludes `code_signing` on `"linux"`/`"macos"`.
- `strict` includes `hk_mo`, `local_ca`, and both `intrusive` + `bigtech` on Windows.
- `ca-only` excludes all `code_signing` even on Windows; orthogonal override `--include-hk-mo` + `--code-signing intrusive` composes cleanly without needing a rigid preset.
- Expired certs (`NotAfter < utcNow`): expired `code_signing` (RFC 3161 timestamp defense) and expired `severity: high` / `global_malicious` are STILL selected; expired `medium`/`low` TLS CA is skipped by default and selected when `IncludeExpired = true`.
- `allowlist.sha256` and `allowlist.orgs` override all presets including `strict`.
- `ResolveHighestValidCatalog` picks user dir (`serial=10`) over stale system dir (`serial=5`) when neither `--catalog` nor `config.catalog_path` is set, and skips a tampered higher-serial dir to fall back or fail closed when explicitly pinned.

- [ ] **Step 2: Run tests to verify they fail**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter "CatalogLoaderTests|RevocationSelectorTests"`
Expected: FAIL (missing `X509CertificateHelper`, `CatalogLoader`, `RevocationSelector`).

- [ ] **Step 3: Implement `X509CertificateHelper`, `CatalogLoader`, and `RevocationSelector`**

- `X509CertificateHelper`: use `X509Certificate2.CreateFromPem`, `SHA256.HashData(cert.RawData)`, `SHA1.HashData(cert.RawData)`, `SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo())`, `Convert.ToBase64String(cert.RawData)`, and parse `X500DistinguishedName` RDN `C=TW` (OID `2.5.4.6`) via `cert.SubjectName.EnumerateRelativeDistinguishedNames()`.
- `CatalogLoader`: parse `checksums.sha256` (`<sha256>  <relative_path>`), verify `index.json`, `base-roots.pem`, and every `cert_path` resolves strictly inside `catalogDir`, compute file SHA-256 against `checksums.sha256`, parse each PEM and assert `loaded.Sha256 == entry.Sha256` and `!loaded.IsTaiwanSubject`.
- `RevocationSelector`: evaluate preset base rules + profile extra flags (`IncludeHkMo`, `IncludeLocalCa`, `IncludeBigTechCodeSigning`, `ExcludeGlobalMalicious`) + platform match (`"all"` or `platformKey`) − `allowlist` (`Sha256` or `Org` match).

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter "CatalogLoaderTests|RevocationSelectorTests"`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/RevokeCNCerts.Core/Crypto src/RevokeCNCerts.Core/Catalog src/RevokeCNCerts.Tests
git commit -m "feat(core): add X509 helper, integrity-checked catalog loader, and selector"
```

---

### Task 3: Offline ECDSA P-256 Signature Verifier & Atomic Online `db update`

**Files:**
- Create: `src/RevokeCNCerts.Core/Crypto/CatalogSignatureVerifier.cs`
- Create: `src/RevokeCNCerts.Core/Catalog/ICatalogHttpClient.cs`
- Create: `src/RevokeCNCerts.Core/Catalog/CatalogUpdater.cs`
- Test: `src/RevokeCNCerts.Tests/Core/CatalogUpdaterTests.cs`

**Interfaces:**
- Consumes: Task 1 (`ReleaseManifest`), Task 2 (`CatalogLoader`)
- Produces:
  - `sealed class CatalogSignatureVerifier`:
    - `void VerifyManifest(byte[] manifestBytes, string base64Signature, string keyId, IReadOnlyDictionary<string, string> trustedPublicKeysById)` (matches `key_id` for smooth key rotation; pure BCL `ECDsa.ImportFromPem` + `VerifyData(..., HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)`)
    - `void VerifyAntiDowngrade(int localSerial, int remoteSerial, bool allowDowngrade)` (accepts `localSerial == 0` for fresh bootstrap)
  - `interface ICatalogHttpClient { Task<byte[]> GetBytesAsync(Uri url, CancellationToken ct); }`
  - `sealed record CatalogUpdateOptions(IReadOnlyDictionary<string, string> TrustedPublicKeysById, bool VerifySignature = true, bool AllowDowngrade = false)`
  - `sealed record CatalogUpdateResult(int PreviousSerial, int NewSerial, bool Updated, string ActiveCatalogDir, IReadOnlyList<string> Warnings)`
  - `sealed class CatalogUpdater(ICatalogHttpClient http, CatalogSignatureVerifier verifier, CatalogLoader loader)`:
    - `Task<CatalogUpdateResult> UpdateAsync(Uri baseUrl, string targetCatalogDir, int currentSerial, CatalogUpdateOptions options, CancellationToken ct)`

- [ ] **Step 1: Write failing tests for signature, anti-downgrade, and atomic swap (Review Focus #1)**

In `CatalogUpdaterTests.cs` (using ephemeral `ECDsa.Create(ECCurve.NamedCurves.nistP256)` keypair + fake `ICatalogHttpClient`):
- Valid signed manifest with `remoteSerial > localSerial` downloads files into temp dir, verifies manifest SHA-256 of `index.json`/`checksums.sha256`/`base-roots.pem` + full `CatalogLoader.LoadAndVerify`, rotates old `catalog` → `catalog.prev`, swaps in new catalog, returns `Updated = true`.
- Forged signature fails with `CatalogSecurityException` and leaves existing `catalog` completely untouched.
- `remoteSerial < localSerial` without `--allow-downgrade` throws `CatalogDowngradeException`; with `AllowDowngrade = true` succeeds.
- `remoteSerial == localSerial` returns `Updated = false` without touching disk.
- Tampered PEM inside remote payload fails `CatalogLoader` verification and leaves existing `catalog` intact (no partial overwrite).
- Custom mirror with `VerifySignature = false` succeeds and records a warning string in result.

- [ ] **Step 2: Run test to verify it fails**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter CatalogUpdaterTests`
Expected: FAIL.

- [ ] **Step 3: Implement `CatalogSignatureVerifier`, `ICatalogHttpClient`, and `CatalogUpdater`**

Download `release-manifest.json` and `release-manifest.json.sig` from `baseUrl`; verify ECDSA P-256 signature (unless `VerifySignature == false`); check `serial`; download `index.json`, `checksums.sha256`, `base-roots.pem`, and each referenced `certs/<sha256>.pem` into a sibling staging directory (`catalog.staging.<guid>`); verify manifest file hashes and run `CatalogLoader.LoadAndVerify(stagingDir)`; only after 100% pass, move `targetCatalogDir` → `catalog.prev` (removing older `.prev` if present) and move `stagingDir` → `targetCatalogDir`. Clean up `stagingDir` on any exception.

- [ ] **Step 4: Run test to verify pass**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter CatalogUpdaterTests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/RevokeCNCerts.Core/Crypto src/RevokeCNCerts.Core/Catalog src/RevokeCNCerts.Tests/Core/CatalogUpdaterTests.cs
git commit -m "feat(core): add ECDSA P-256 offline verification and atomic catalog updater"
```

---

### Task 4: Scope Path Layout, Config/State Ledger Stores & Conflict-Safe Backup/Restore

**Files:**
- Create: `src/RevokeCNCerts.Core/Storage/IFileOwnershipRestorer.cs`
- Create: `src/RevokeCNCerts.Core/Storage/PathLayout.cs`
- Create: `src/RevokeCNCerts.Core/Storage/ConfigStore.cs`
- Create: `src/RevokeCNCerts.Core/Storage/StateLedgerStore.cs`
- Create: `src/RevokeCNCerts.Core/Storage/BaselineBackupManager.cs`
- Test: `src/RevokeCNCerts.Tests/Core/PathLayoutTests.cs`
- Test: `src/RevokeCNCerts.Tests/Core/StateAndBackupTests.cs`

**Interfaces:**
- Consumes: Task 1 models & `CoreJsonContext`
- Produces:
  - `interface IFileOwnershipRestorer { void RestoreUserOwnershipIfSudo(string path); }` + `UnixSudoOwnershipRestorer` (no-op on Windows; on Linux/macOS checks `SUDO_UID`/`SUDO_GID` and runs `chown`)
  - `sealed record ScopedPaths(string ConfigFile, string DataDir, string StateFile, string BaselineDir, string CatalogDir, string ManagedBundleFile)`
  - `sealed class PathLayout`: `ScopedPaths Resolve(TargetScope scope, IReadOnlyDictionary<string, string?>? envOverride = null)` (handles Windows `%ProgramData%`/`%LOCALAPPDATA%`/`%APPDATA%`, Linux/macOS `/etc/revokecncerts` & `/var/lib/revokecncerts` vs `~/.config/revokecncerts` & `~/.local/share/revokecncerts`, resolving `SUDO_USER` home when running as root under `sudo`)
  - `sealed class ConfigStore`: `UserConfig LoadOrDefault(string path)`, `void Save(string path, UserConfig config)`, `AllowlistConfig MergeAllowlists(AllowlistConfig systemAllowlist, AllowlistConfig userAllowlist)` (union of `Sha256` & `Orgs`)
  - `sealed class StateLedgerStore`: `OwnedLedger LoadOrEmpty(string path)`, `void Save(string path, OwnedLedger ledger)` (machine-only: `OwnedEntries`, `ArchivedCert`, `LastSyncAt`, `LastCatalogSerial` — NO `DesiredPolicy`)
  - `sealed class BaselineBackupManager`:
    - `BaselineFileRecord CaptureFirstTouchIfAbsent(string baselineDir, string adapterId, string targetPath)` (captures original file ONLY once on first touch; subsequent `apply` runs never overwrite baseline original)
    - `void RecordPostApplyFileHash(string baselineDir, string targetPath)`
    - `BaselineManifest LoadManifest(string baselineDir)`
    - `void RestoreRawBaselineFile(BaselineFileRecord record, string baselineDir, bool force)` (verifies current file SHA-256 == `record.PostApplySha256`, throws `RestoreConflictException` if modified and `!force`)

- [ ] **Step 1: Write failing tests (including Review Focus #3 & #5)**

- `PathLayoutTests.cs`: verifies Windows system/user paths, Linux/macOS system/user paths, and `SUDO_USER` home resolution when `EUID=0` + `SUDO_USER=alice` (Review Focus #3).
- `StateAndBackupTests.cs`:
  - `ConfigStore.MergeAllowlists` unions system and user allowlists cleanly.
  - `StateLedgerStore` persists per-adapter `OwnedEntries` and `ArchivedCert` DER bytes across reloads without storing `DesiredPolicy`.
  - `BaselineBackupManager` captures original file on first touch and does NOT overwrite it on a second `CaptureFirstTouchIfAbsent` call.
  - Modifying the target file after `apply` causes `RestoreRawBaselineFile(..., force: false)` to throw `RestoreConflictException` leaving the user's modified file untouched; `RestoreRawBaselineFile(..., force: true)` succeeds (Review Focus #5).

- [ ] **Step 2: Run tests to verify they fail**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter "PathLayoutTests|StateAndBackupTests"`
Expected: FAIL.

- [ ] **Step 3: Implement `PathLayout`, `IFileOwnershipRestorer`, `ConfigStore`, `StateLedgerStore`, and `BaselineBackupManager`**

Ensure atomic file writes (`write to .tmp` + `File.Move(..., overwrite: true)`) for `config.json`, `state.json`, and `manifest.json`, and invoke `IFileOwnershipRestorer.RestoreUserOwnershipIfSudo` on every user-scope file written.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter "PathLayoutTests|StateAndBackupTests"`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/RevokeCNCerts.Core/Storage src/RevokeCNCerts.Tests/Core
git commit -m "feat(core): add scoped path layout, state ledger, and conflict-safe backup manager"
```

---

### Task 5: `ITargetAdapter` Contract & Reconciliation Orchestrator

**Files:**
- Create: `src/RevokeCNCerts.Core/Orchestration/ITargetAdapter.cs`
- Create: `src/RevokeCNCerts.Core/Orchestration/IPrivilegeChecker.cs`
- Create: `src/RevokeCNCerts.Core/Orchestration/RevocationOrchestrator.cs`
- Modify: `src/RevokeCNCerts.Core/Serialization/CoreJsonContext.cs` (register `PlanSummary`, `ApplySummary`, `VerifySummary`, `RestoreSummary`)
- Test: `src/RevokeCNCerts.Tests/Core/RevocationOrchestratorTests.cs`

**Interfaces:**
- Consumes: Tasks 1–4 (`LoadedCatalog`, `RevocationSelector`, `ConfigStore`, `StateLedgerStore`, `BaselineBackupManager`, `PathLayout`)
- Produces:
  - `interface IPrivilegeChecker { bool IsElevated(); }`
  - `interface ITargetAdapter`:
    - Metadata: `string Id`, `TargetCategory Category`, `string DisplayName`, `IReadOnlyList<string> SupportedPlatforms`, `TargetScope SupportedScope`, `TargetMode Mode`, `TrustStoreModel TrustStoreModel`
    - `IReadOnlyList<TargetInstance> Detect(TargetScope effectiveScope)`
    - `TargetPlan Plan(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired, AdapterLedgerEntry owned)`
    - `ApplyResult Apply(TargetPlan plan, BaselineBackupManager baselineBackup, string baselineDir, AdapterLedgerEntry owned)`
    - `VerifyResult Verify(TargetInstance instance, IReadOnlyList<LoadedCertEntry> desired)`
    - `void Restore(TargetInstance instance, AdapterLedgerEntry owned, BaselineBackupManager baselineBackup, string baselineDir, bool rawBaseline, bool force)` (logical undo via `owned` by default; raw file overwrite only when `rawBaseline == true`)
  - `sealed class RevocationOrchestrator`:
    - `PlanSummary Plan(LoadedCatalog catalog, DesiredPolicy policy, AllowlistConfig allowlist, TargetScope requestedScope, IReadOnlySet<string>? targetFilter)`
    - `ApplySummary Apply(LoadedCatalog catalog, DesiredPolicy policy, AllowlistConfig allowlist, TargetScope requestedScope, IReadOnlySet<string>? targetFilter)` (throws `ElevationRequiredException` -> exit code `3` when system targets selected without elevation; best-effort per adapter: commits succeeded adapters to `OwnedLedger`, excludes failed adapters, returns `HasFailures = true` -> exit code `1`)
    - `VerifySummary Verify(LoadedCatalog catalog, DesiredPolicy policy, AllowlistConfig allowlist, bool hasEverApplied, IReadOnlySet<string>? targetFilter)` (reads system & user state read-only without elevation; supports fresh-PC baseline check before first `apply` with `HasEverApplied = false` notice; exit code `0` for `Protected`/`Inherited`/`PartiallyProtected`, `2` if any target is `Drifted`)
    - `RestoreSummary Restore(TargetScope scope, bool rawBaseline, bool force)` (one-click `Baseline Restore`: runs logical undo across all adapters in `OwnedLedger`, clears `OwnedLedger`, and leaves pre-existing unowned entries untouched)

- [ ] **Step 1: Write failing tests using fake adapters (Review Focus #2, #4 & Partial Failure)**

In `RevocationOrchestratorTests.cs`:
- Non-elevated `Apply` with `TargetScope.System` throws `ElevationRequiredException` and invokes zero adapter `Apply` calls (Review Focus #2).
- Non-elevated `Verify` inspects both system and user adapters read-only; works cleanly on a fresh PC (`HasEverApplied = false`) returning `ExitCodes.Drifted` (`2`) with baseline-audit flag; returns `ExitCodes.Ok` when all are `Protected`/`Inherited`/`PartiallyProtected` (Review Focus #2).
- Partial failure: when Adapter A succeeds and Adapter B throws (e.g. locked profile), Adapter A's entries ARE committed to `OwnedLedger`, Adapter B's entries are NOT committed, and `ApplySummary.HasFailures == true`.
- Desired-state reconciliation: applying `strict` records `OwnedEntries`; adding one cert to `allowlist` and re-running `Apply` computes `ToRemove` containing ONLY that owned cert and never touches a pre-existing unowned cert in the fake store (Review Focus #4).
- `PositiveTrustOnly` adapter receives only `RootCa`/`LocalCa` in `ToAdd`, places `CrossSignedCa`/`IntermediateCa`/`OrgTls` in `UnsupportedEntries`, and reports `PartiallyProtected` without triggering exit code `2`.
- One-click `Restore` executes logical undo across all `OwnedEntries` (preserving unrelated post-apply changes) and clears `OwnedLedger`.

- [ ] **Step 2: Run test to verify it fails**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter RevocationOrchestratorTests`
Expected: FAIL.

- [ ] **Step 3: Implement `ITargetAdapter`, `IPrivilegeChecker`, and `RevocationOrchestrator`**

Keep `TrustStoreModel` filtering centralized via a helper (`FilterForTrustStoreModel(TrustStoreModel, desired)`) so every `PositiveTrustOnly` adapter shares identical semantics and never diverges.

- [ ] **Step 4: Run test to verify pass**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter RevocationOrchestratorTests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/RevokeCNCerts.Core/Orchestration src/RevokeCNCerts.Tests/Core/RevocationOrchestratorTests.cs
git commit -m "feat(core): add ITargetAdapter contract and reconciliation orchestrator"
```

---

### Task 6: Cross-Platform `CaBundleEngine` & `DeclarativeGeneratorEngine`

**Files:**
- Create: `src/RevokeCNCerts.Engines/Bundle/CaBundleEngine.cs`
- Create: `src/RevokeCNCerts.Engines/Declarative/DeclarativeGeneratorEngine.cs`
- Test: `src/RevokeCNCerts.Tests/Engines/CaBundleEngineTests.cs`
- Test: `src/RevokeCNCerts.Tests/Engines/DeclarativeGeneratorEngineTests.cs`

**Interfaces:**
- Consumes: Task 1–2 (`LoadedCertEntry`, `X509CertificateHelper`), Task 4 (`IFileOwnershipRestorer`)
- Produces:
  - `sealed record CaBundleBuildResult(int BaseCount, int RemovedCount, int OutputCount, string OutputPath)`
  - `sealed class CaBundleEngine(IFileOwnershipRestorer ownershipRestorer)`:
    - `CaBundleBuildResult BuildFilteredBundle(string baseRootsPemPath, IReadOnlySet<string> revokedSha256, string outputPath, bool isUserScope)`
    - `IReadOnlyList<string> FindPresentRevokedRoots(string bundlePath, IReadOnlySet<string> revokedSha256)`
  - `sealed class DeclarativeGeneratorEngine`:
    - `string GenerateNixOsModule(IReadOnlyList<LoadedCertEntry> entries, int catalogSerial)` (produces valid NixOS module overriding `security.pki` / filtering `cacert` package by SHA-256 + `programs.chromium` / `services` policy declarations)
    - `string GenerateLinuxChromiumPolicyJson(IReadOnlyList<LoadedCertEntry> entries)` (JSON `{"CADistrustedCertificates": ["<base64-der>", ...]}` using AOT `JsonWriter`)
    - `string GenerateShellEnvSnippet(IReadOnlyDictionary<string, string> envVars)`

- [ ] **Step 1: Write failing tests**

- `CaBundleEngineTests.cs`: builds a temp `base-roots.pem` containing 3 ephemeral roots (2 trusted + 1 revoked); verifies `BuildFilteredBundle` outputs 2 roots, `FindPresentRevokedRoots` returns empty, and calling `BuildFilteredBundle` never touches Windows `LocalMachine\Root`.
- `DeclarativeGeneratorEngineTests.cs`:
  - Verifies generated NixOS `.nix` module contains `cacert`, all selected root SHA-256s, and Chromium `CADistrustedCertificates` Base64 DER strings.
  - Verifies `GenerateLinuxChromiumPolicyJson` produces valid JSON with Base64 DER strings matching `entry.Certificate.Base64Der` (NOT `spki_sha256`).

- [ ] **Step 2: Run tests to verify they fail**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter "CaBundleEngineTests|DeclarativeGeneratorEngineTests"`
Expected: FAIL.

- [ ] **Step 3: Implement `CaBundleEngine` and `DeclarativeGeneratorEngine`**

- `CaBundleEngine`: parse `baseRootsPemPath` with `X509CertificateHelper.LoadPemBundle`, filter out any cert whose `Sha256` is in `revokedSha256`, write atomically to `outputPath` with UTF-8 LF, call `ownershipRestorer` when `isUserScope`.
- `DeclarativeGeneratorEngine`: use `Utf8JsonWriter` (zero reflection) for Chromium JSON and deterministic LF string building for NixOS `.nix` module.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter "CaBundleEngineTests|DeclarativeGeneratorEngineTests"`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/RevokeCNCerts.Engines/Bundle src/RevokeCNCerts.Engines/Declarative src/RevokeCNCerts.Tests/Engines
git commit -m "feat(engines): add cross-platform CaBundleEngine and DeclarativeGeneratorEngine"
```

---

### Task 7: `WindowsStoreEngine` & `WindowsOsAdapter`

**Files:**
- Create: `src/RevokeCNCerts.Engines/Windows/IWindowsCertificateStore.cs`
- Create: `src/RevokeCNCerts.Engines/Windows/IWindowsCodeSigningPolicyProvider.cs`
- Create: `src/RevokeCNCerts.Engines/Windows/WindowsStoreEngine.cs`
- Create: `src/RevokeCNCerts.Adapters/Os/WindowsOsAdapter.cs`
- Test: `src/RevokeCNCerts.Tests/Engines/WindowsStoreEngineTests.cs`
- Test: `src/RevokeCNCerts.Tests/Adapters/WindowsOsAdapterTests.cs`

**Interfaces:**
- Consumes: Task 1, 2, 4, 5 (`ITargetAdapter`, `LoadedCertEntry`, `BaselineBackupManager`, `AdapterLedgerEntry`)
- Produces:
  - `interface IWindowsCertificateStore`:
    - `IReadOnlySet<string> ListDisallowedSha256(StoreLocation location)`
    - `void AddToDisallowed(StoreLocation location, byte[] rawDer)`
    - `bool RemoveFromDisallowed(StoreLocation location, string sha256)`
  - `sealed class NativeWindowsCertificateStore : IWindowsCertificateStore` (marked `[SupportedOSPlatform("windows")]`, uses BCL `new X509Store(StoreName.Disallowed, location)`; NEVER touches `StoreName.Root` or `AuthRoot`)
  - `interface IWindowsCodeSigningPolicyProvider` + `DisallowedOnlyCodeSigningPolicyProvider` (v1 extension seam)
  - `sealed class WindowsStoreEngine(IWindowsCertificateStore store, IWindowsCodeSigningPolicyProvider codeSigningPolicy)`
  - `sealed class WindowsOsAdapter(WindowsStoreEngine engine) : ITargetAdapter` (`Id = "os-windows"`, `Category = TargetCategory.Os`, `SupportedPlatforms = ["windows"]`, `SupportedScope = TargetScope.All`, `Mode = TargetMode.Mutating`, `TrustStoreModel = TrustStoreModel.ExplicitDistrust`)

- [ ] **Step 1: Write failing tests (including Review Focus #4 & optional Windows `CurrentUser` live round-trip)**

- `WindowsStoreEngineTests.cs` (using `InMemoryWindowsCertificateStore` for cross-platform unit tests):
  - System scope writes ONLY to `StoreLocation.LocalMachine`, never `CurrentUser`.
  - User scope writes ONLY to `StoreLocation.CurrentUser`.
  - Pre-existing unowned cert in `Disallowed` is NOT removed during `ToRemove` reconciliation or `Restore` (Review Focus #4).
  - Adding an ephemeral test cert to real `CurrentUser\Disallowed` and immediately removing it (guarded by `OperatingSystem.IsWindows()` in a dedicated `[Fact]` with `try/finally` cleanup) verifies real BCL `X509Store` round-trip without polluting the host machine.
- `WindowsOsAdapterTests.cs`: verifies `Plan`/`Apply`/`Verify`/`Restore` include both TLS CAs (`root_ca`, `cross_signed_ca`, `intermediate_ca`, `org_tls`) and Windows `code_signing`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter "WindowsStoreEngineTests|WindowsOsAdapterTests"`
Expected: FAIL.

- [ ] **Step 3: Implement `WindowsStoreEngine` and `WindowsOsAdapter`**

Verify `NativeWindowsCertificateStore` computes SHA-256 on each `X509Certificate2.RawData` in `Disallowed` (not SHA-1 `Thumbprint` alone) for exact matching, opens store with `OpenFlags.ReadOnly` for `List`/`Verify` and `OpenFlags.ReadWrite` only for `Add`/`Remove`.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter "WindowsStoreEngineTests|WindowsOsAdapterTests"`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/RevokeCNCerts.Engines/Windows src/RevokeCNCerts.Adapters/Os/WindowsOsAdapter.cs src/RevokeCNCerts.Tests
git commit -m "feat(windows): add WindowsStoreEngine and WindowsOsAdapter"
```

---

### Task 8: `MacOsTrustEngine`, `LinuxPkiEngine` & Unix/NixOS OS Adapters

**Files:**
- Create: `src/RevokeCNCerts.Engines/Process/IProcessRunner.cs`
- Create: `src/RevokeCNCerts.Engines/Process/ProcessRunner.cs`
- Create: `src/RevokeCNCerts.Engines/Darwin/MacOsTrustEngine.cs`
- Create: `src/RevokeCNCerts.Engines/Linux/LinuxPkiEngine.cs`
- Create: `src/RevokeCNCerts.Adapters/Os/MacOsOsAdapter.cs`
- Create: `src/RevokeCNCerts.Adapters/Os/LinuxOsAdapter.cs`
- Create: `src/RevokeCNCerts.Adapters/Os/NixOsAdapter.cs`
- Test: `src/RevokeCNCerts.Tests/Engines/MacOsTrustEngineTests.cs`
- Test: `src/RevokeCNCerts.Tests/Engines/LinuxPkiEngineTests.cs`
- Test: `src/RevokeCNCerts.Tests/Adapters/UnixAndNixOsAdapterTests.cs`

**Interfaces:**
- Consumes: Tasks 1, 2, 4, 5, 6 (`CaBundleEngine`, `DeclarativeGeneratorEngine`, `IFileOwnershipRestorer`)
- Produces:
  - `sealed record ProcessResult(int ExitCode, string StdOut, string StdErr)`
  - `interface IProcessRunner { ProcessResult Run(string fileName, IReadOnlyList<string> args, string? workingDir = null); }`
  - `sealed class MacOsTrustEngine(IProcessRunner process)` (parses `security trust-settings-export -d` XML plist via BCL `System.Xml.Linq`, executes `security add-trusted-cert -d -r deny -k /Library/Keychains/System.keychain` / `remove-trusted-cert -d`, and provides non-destructive XML `.plist` merge for `--force-browser-policy`)
  - `enum LinuxDistroTrustKind { P11KitArch, P11KitRedHat, DebianCaCertificates, Unknown }`
  - `sealed class LinuxPkiEngine(IProcessRunner process, CaBundleEngine bundleEngine)`:
    - Detects distro trust layout (`/etc/ca-certificates/trust-source/blacklist`, `/etc/pki/ca-trust/source/blacklist`, `/etc/ca-certificates.conf`).
    - For `p11-kit` (`ExplicitDistrust`): writes `revokecncerts-<sha256>.p11-kit` trust-policy objects with `x-distrusted: true` + `public-key-info` (SPKI) + certificate block, runs `update-ca-trust` / `trust extract-compat`.
    - For Debian (`PositiveTrustOnly`): updates `/etc/ca-certificates.conf` (`!<entry>` lines for matching roots, backed up before edit) and runs `update-ca-certificates`.
  - `MacOsOsAdapter` (`Id = "os-macos"`), `LinuxOsAdapter` (`Id = "os-linux"`), `NixOsAdapter` (`Id = "os-nixos"`, `Mode = TargetMode.DeclarativeExport`, `TrustStoreModel = TrustStoreModel.PositiveTrustOnly`)

- [ ] **Step 1: Write failing tests (including Review Focus #3)**

- `MacOsTrustEngineTests.cs` (fake `IProcessRunner` + sample exported Admin Trust Settings XML plist): verifies parsing existing denied SHA-1/SHA-256 entries, calling `security add-trusted-cert -d -r deny` for `ToAdd`, calling `remove-trusted-cert -d` only for owned `ToRemove`, and preserving unrelated keys when merging XML `.plist`.
- `LinuxPkiEngineTests.cs` (temp root filesystem + fake `IProcessRunner`):
  - `p11-kit` mode writes `.p11-kit` file containing `x-distrusted: true` and `public-key-info`, invokes `update-ca-trust`, removes only `revokecncerts-*.p11-kit` files on `ToRemove`/`Restore`.
  - Debian mode toggles `!mozilla/...` entries in `ca-certificates.conf` (preserving unrelated lines), skips `cross_signed_ca`/`intermediate_ca` (`PositiveTrustOnly`), invokes `update-ca-certificates`.
- `UnixAndNixOsAdapterTests.cs`: verifies `NixOsAdapter.Apply` writes deterministic `.nix` module to `/etc/revokecncerts/revokecncerts.nix` (system) or `~/.config/revokecncerts/revokecncerts.nix` (user) and prints `imports` + `nixos-rebuild switch` guidance; `NixOsAdapter.Verify` inspects live `/etc/ssl/certs/ca-bundle.crt` returning `Drifted` before rebuild and `PartiallyProtected` after rebuild; `LinuxOsAdapter` reports `PartiallyProtected` on Debian when `intermediate_ca` entries exist and invokes `IFileOwnershipRestorer` for user-scope files (Review Focus #3).

- [ ] **Step 2: Run tests to verify they fail**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter "MacOsTrustEngineTests|LinuxPkiEngineTests|UnixAndNixOsAdapterTests"`
Expected: FAIL.

- [ ] **Step 3: Implement `ProcessRunner`, `MacOsTrustEngine`, `LinuxPkiEngine`, and the 3 OS adapters**

Inject root directory prefix (default `"/"`) into `LinuxPkiEngine` so all unit tests run cleanly on Windows and Linux without touching host `/etc`.

- [ ] **Step 4: Run tests to verify pass**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter "MacOsTrustEngineTests|LinuxPkiEngineTests|UnixAndNixOsAdapterTests"`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/RevokeCNCerts.Engines/Process src/RevokeCNCerts.Engines/Darwin src/RevokeCNCerts.Engines/Linux src/RevokeCNCerts.Adapters/Os src/RevokeCNCerts.Tests
git commit -m "feat(os): add macOS, Linux p11-kit/Debian, and NixOS engines and adapters"
```

---

### Task 9: Lightweight Native Scheduler Engine

**Files:**
- Create: `src/RevokeCNCerts.Engines/Schedule/IScheduleEngine.cs`
- Create: `src/RevokeCNCerts.Engines/Schedule/NativeScheduleEngine.cs`
- Test: `src/RevokeCNCerts.Tests/Engines/NativeScheduleEngineTests.cs`

**Interfaces:**
- Consumes: Task 8 (`IProcessRunner`)
- Produces:
  - `sealed record ScheduleStatus(bool Installed, string Backend, string? Details)`
  - `interface IScheduleEngine`:
    - `ScheduleStatus Install(string executablePath, TargetScope scope)`
    - `ScheduleStatus Remove(TargetScope scope)`
    - `ScheduleStatus GetStatus(TargetScope scope)`
  - `sealed class NativeScheduleEngine(IProcessRunner process, string? platformOverride = null, string? rootDirOverride = null) : IScheduleEngine`

- [ ] **Step 1: Write failing tests**

In `NativeScheduleEngineTests.cs` (fake `IProcessRunner` + temp root dir):
- Windows invokes `schtasks.exe` to create/delete/query task `RevokeCNCertsSync` executing `"<exe>" sync --quiet` on weekly schedule (+ logon/startup trigger).
- Linux writes `revokecncerts-sync.service` (`Type=oneshot`, `ExecStart=<exe> sync --quiet`) and `revokecncerts-sync.timer` (`OnCalendar=weekly`, `Persistent=true`) and runs `systemctl daemon-reload` + `enable --now`.
- macOS writes `com.revokecncerts.sync.plist` with `StartCalendarInterval` and calls `launchctl load`/`unload`.
- NixOS returns `Installed = false`, `Backend = "nixos-declarative"` with guidance message instead of installing a timer.

- [ ] **Step 2: Run test to verify it fails**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter NativeScheduleEngineTests`
Expected: FAIL.

- [ ] **Step 3: Implement `IScheduleEngine` and `NativeScheduleEngine`**

Use `IProcessRunner` and deterministic LF unit/plist generation with no shell string interpolation (`ProcessStartInfo.ArgumentList`).

- [ ] **Step 4: Run test to verify pass**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter NativeScheduleEngineTests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/RevokeCNCerts.Engines/Schedule src/RevokeCNCerts.Tests/Engines/NativeScheduleEngineTests.cs
git commit -m "feat(engines): add native OS lightweight scheduler engine"
```

---

### Task 10: Static Adapter Registry, Pure DI Composition Root & CLI Commands

**Files:**
- Create: `src/RevokeCNCerts.Adapters/AdapterRegistry.cs`
- Modify: `src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj` (add `RestFetch.Core` package reference)
- Create: `src/RevokeCNCerts.Cli/Composition/RestFetchCatalogHttpClient.cs`
- Create: `src/RevokeCNCerts.Cli/Composition/AppCompositionRoot.cs`
- Create: `src/RevokeCNCerts.Cli/Commands/CommandRunner.cs`
- Create: `src/RevokeCNCerts.Cli/Commands/CommandLineFactory.cs`
- Modify: `src/RevokeCNCerts.Cli/Program.cs`
- Test: `src/RevokeCNCerts.Tests/Cli/CommandRunnerTests.cs`

**Interfaces:**
- Consumes: Tasks 1–9
- Produces:
  - `static class AdapterRegistry`: `IReadOnlyList<ITargetAdapter> CreateAll(WindowsStoreEngine, MacOsTrustEngine, LinuxPkiEngine, DeclarativeGeneratorEngine)`
  - `sealed class AppCompositionRoot`: `static AppServices CreateDefault()` (Pure DI, zero reflection)
  - `sealed class CommandRunner`: methods for `plan`, `apply` (persists effective policy to `config.json` unless `--no-save`; on-demand `CaBundleEngine` only when consumer enabled), `sync` (strictly offline by default; optional `--with-db-update`), `verify` (supports fresh-PC baseline check before first `apply`), `restore` (logical undo via `OwnedLedger`, auto-removes any installed scheduled sync task via `IScheduleEngine.Remove`, supports `--raw-baseline` + `--force`), `db update|list|check`, `schedule install|remove|status`, `export nixos|bundle` returning integer `ExitCodes`
  - `static class CommandLineFactory`: builds `XenoAtom.CommandLine.CommandApp` wiring all subcommands and orthogonal flags (`--preset`, `--include-hk-mo`, `--include-local-ca`, `--code-signing none|intrusive|all`, `--include-expired`, `--scope`, `--target`, `--catalog`, `--format text|json`, `--yes`, `--no-save`, `--quiet`, `--with-db-update`, `--raw-baseline`, `--force`, `--output`, `--interactive`)

- [ ] **Step 1: Write failing CLI command tests (including Review Focus #2 & #5)**

In `CommandRunnerTests.cs` (injecting in-memory adapters, temp catalog/config/state dirs, fake privilege checker, fake `IScheduleEngine`):
- `plan` returns `0` and outputs planned counts without modifying config/state or creating baseline backups.
- `apply --scope system --yes` when `!IsElevated()` returns exit code `3` and writes nothing (Review Focus #2).
- `apply --preset strict --include-hk-mo --yes` persists confirmed policy to `config.json` (while `--no-save` leaves `config.json` unchanged); subsequent offline `sync --quiet` reads `config.json` and makes zero HTTP calls.
- `restore` runs logical undo across `OwnedLedger` AND calls `IScheduleEngine.Remove` so scheduled sync never resurrects the blocklist next week (Review Focus #5).
- `verify --format json` works on a fresh PC before first `apply` (prints baseline notice + returns `2`), and returns `0` when all targets are `Protected`/`Inherited`/`PartiallyProtected`.
- `db check` returns `0` on valid catalog, `1` on tampered catalog.
- `export nixos --output <file>` and `export bundle --output <file>` write valid outputs and return `0`.

- [ ] **Step 2: Run test to verify it fails**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter CommandRunnerTests`
Expected: FAIL.

- [ ] **Step 3: Implement `AdapterRegistry`, `RestFetchCatalogHttpClient`, `AppCompositionRoot`, `CommandRunner`, `CommandLineFactory`, and `Program.cs`**

- Ensure `RestFetchCatalogHttpClient` respects `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` and `UserConfig.Proxy`.
- Register JSON output DTOs for `verify --format json` / `plan --format json` in `CoreJsonContext` (no reflection!).
- Map `ElevationRequiredException` → exit code `3`, drift → `2`, errors → `1`.

- [ ] **Step 4: Run test to verify pass**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter CommandRunnerTests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/RevokeCNCerts.Adapters/AdapterRegistry.cs src/RevokeCNCerts.Cli src/RevokeCNCerts.Tests/Cli/CommandRunnerTests.cs
git commit -m "feat(cli): add static adapter registry, Pure DI root, and CLI subcommands"
```

---

### Task 11: Interactive Terminal Wizard (`XenoAtom.Terminal.UI`) & NativeAOT Publish Verification

**Files:**
- Create: `src/RevokeCNCerts.Cli/Ui/InteractiveWizard.cs`
- Modify: `src/RevokeCNCerts.Cli/Program.cs` (route no-args TTY / `--interactive` to `InteractiveWizard`)
- Test: `src/RevokeCNCerts.Tests/Cli/InteractiveWizardTests.cs`

**Interfaces:**
- Consumes: Task 10 (`CommandRunner`, `AppServices`)
- Produces:
  - `sealed class InteractiveWizard(CommandRunner runner)`:
    - `Task<int> RunAsync(WizardOptions options, CancellationToken ct)`
    - 4-step flow matching spec §9: (1) auto-detect OS, elevation, and Phase 1 adapters; (2) select preset (`balanced` / `strict` / `ca-only`), `hk_mo`, `local_ca`, Windows `code_signing` tiers; (3) show dry-run `plan` summary including `PositiveTrustOnly` boundaries and ask confirmation; (4) execute `apply` and offer optional `schedule install` (skipped on NixOS).

- [ ] **Step 1: Write failing tests for wizard state transitions**

In `InteractiveWizardTests.cs`: extract pure view-model / step-selection logic (`WizardSelectionModel.ToDesiredPolicy()`) and verify:
- Selecting `balanced` + `IncludeHkMo = true` produces matching `DesiredPolicy`.
- Canceling at Step 3 confirmation exits `0` with zero `Apply` calls.
- Accepting confirmation runs `Apply` and returns `0`.

- [ ] **Step 2: Run test to verify it fails**

Run: `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj --filter InteractiveWizardTests`
Expected: FAIL.

- [ ] **Step 3: Implement `InteractiveWizard` and wire into `Program.cs`**

Use `XenoAtom.Terminal.UI` for the interactive terminal UI; when `!Console.IsInputRedirected && args.Length == 0` (or `--interactive` passed), launch `InteractiveWizard`; otherwise dispatch `CommandLineFactory`.

- [ ] **Step 4: Run full test suite AND NativeAOT Release publish verification**

Run:
1. `dotnet test src/RevokeCNCerts.Tests/RevokeCNCerts.Tests.csproj -c Release`
   Expected: All tests PASS, 0 warnings, 0 errors.
2. `dotnet publish src/RevokeCNCerts.Cli/RevokeCNCerts.Cli.csproj -c Release -r win-x64`
   Expected: NativeAOT compilation succeeds with 0 IL2xxx/IL3xxx trim/AOT warnings and outputs `revokecncerts.exe`.
3. `.\src\RevokeCNCerts.Cli\bin\Release\net11.0\win-x64\publish\revokecncerts.exe --help`
   Expected: Exits `0` and lists all subcommands (`plan`, `apply`, `sync`, `verify`, `restore`, `db`, `schedule`, `export`).

- [ ] **Step 5: Commit**

```bash
git add src/RevokeCNCerts.Cli src/RevokeCNCerts.Tests/Cli/InteractiveWizardTests.cs
git commit -m "feat(cli): add interactive terminal wizard and verify NativeAOT publish"
```

---

## Follow-Up Plans (Out of Scope for Plan 1, Executed Sequentially After Phase 1 Passes)

- **Plan 2 (Phase 2 — Browsers):** Add `Microsoft.Data.Sqlite` + `SQLitePCLRaw.bundle_e_sqlite3`, implement `NssEngine` (`cert9.db` + `key4.db` empty-primary-password HMAC authentication + Primary Password detection + profile lock protection + real Firefox CI verification), `FirefoxAdapter`, `ChromiumAdapter` (Win/macOS `Inherited` + `--force-browser-policy` + Linux JSON policy), `SafariAdapter`, and `LinuxUserNssAdapter` (`~/.pki/nssdb`).
- **Plan 3 (Phase 3 — Language Runtimes):** Implement `JvmCacertsEngine` (`keytool` + pure-BCL JKS fallback + removed-cert DER archival), `JdkAdapter`, `PythonAdapter`, `NodeJsAdapter`, `DenoAdapter`, `BunAdapter`, and `OsInheritedRuntimesAdapter` (.NET / Go / Haskell / Zig with real Windows `Disallowed` check / dynamic Rust & C/C++).
- **Plan 4 (Phase 4 — Common Software & Catalog Tooling):** Implement `ThunderbirdAdapter`, `GitAdapter`, `Msys2Adapter`, `HostDockerFlatpakAdapter`, `JetBrainsAdapter` (fixture-tested), plus `tools/` CCADB full-record (Owner/Country/SPKI cross-signing) + `RevokeChinaCerts` migration script generating the initial signed `catalog/` dataset.
