# RevokeCNCerts Phase 2 (Browser Layer & NSS Engine) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver full Phase 2 browser protection (`NssEngine` with `key4.db` HMAC-authenticated `cert9.db` distrust writes, Firefox / LibreWolf / Zen adapter, Chromium / Edge / Brave / Vivaldi adapter with unmanaged OS-inherited default + `--force-browser-policy` + Linux JSON policies, Safari `VerifyOnly` adapter, and Linux `~/.pki/nssdb` shared NSS adapter), verified against a real Firefox / NSS process with 0 NativeAOT/trim warnings.

**Architecture:** Extends the existing 5-project `.NET 11` NativeAOT architecture (`Core <- Engines <- Adapters <- Cli`, Pure DI, zero reflection). Adds `Microsoft.Data.Sqlite` (`11.0.0`, raw `SqliteConnection`/`SqliteCommand`/`SqliteDataReader`, no ORM per ADR-0001) to `RevokeCNCerts.Engines`, implements pure-BCL cryptographic `key4.db` PBE key unwrapping and `cert9.db` `metaData` HMAC authentication inside `NssEngine`, and registers the four browser adapters statically in `AdapterRegistry`.

**Tech Stack:** C# / `.NET 11.0` (`PublishAot=true`, `TrimMode=full`, `InvariantGlobalization=true`), `Microsoft.Data.Sqlite` (`11.0.0`), .NET BCL (`System.Formats.Asn1`, `System.Security.Cryptography`, `Microsoft.Win32.Registry`, `System.Xml.Linq`), `xunit.v3` (`4.0.4`).

**Spec:** [docs/superpowers/specs/2026-12-08-revokecncerts-design.md](file:///c:/Codes/RevokeCNCerts/docs/superpowers/specs/2026-12-08-revokecncerts-design.md) · **Glossary:** [GLOSSARY.md](file:///c:/Codes/RevokeCNCerts/GLOSSARY.md) · **ADRs:** `docs/adr/0001`, `docs/adr/0004`, `docs/adr/0005`

## Global Constraints

- **Target framework & AOT:** `net11.0`, `PublishAot=true`, `TrimMode=full`, `JsonSerializerIsReflectionEnabledByDefault=false`, `InvariantGlobalization=true`; zero IL2xxx/IL3xxx warnings; raw `Microsoft.Data.Sqlite` only (no EF Core/Dapper, no DI container, no reflection).
- **Code style:** Tabs, LF, K&R braces, `sealed` leaf types, `.ConfigureAwait(false)` on all production awaits, zero `#pragma warning disable`, `TreatWarningsAsErrors=true` in Release.
- **Platform guards:** `OperatingSystem.IsWindows()` / `IsLinux()` / `IsMacOS()` and `[SupportedOSPlatform(...)]` (no `#if WINDOWS` macros).
- **No Mainland commercial software in tests:** All NSS/browser tests use dynamically generated ephemeral X.509 certificates (`EphemeralCertFactory`) and clean up automatically.
- **Commit budget (`AGENTS.md`):** 250–350 lines of business logic per commit, strictly ≤ 500 lines; Conventional Commits; verify `dotnet test -c Release` before every commit.

## Review Focus

1. **`cert9.db` `metaData` HMAC signature validity (`CKR_SIGNATURE_INVALID`):** Real NSS (`certutil -L` / real Firefox) must recognize written `CKO_NSS_TRUST` rows as `p,p,p` distrusted without invalid-signature warnings or silent drops (pinned in Task 1 & Task 6).
2. **Primary-Password-locked profiles:** Non-empty Primary Password in `key4.db` must never be mutated, must never fail with an unhandled crypto exception, and must report `VerifyStatus.Unsupported("PrimaryPasswordLocked")` (pinned in Task 1 & Task 2).
3. **Running Firefox profile lock protection:** Profiles locked by an active browser process (`parent.lock` held open on Windows, live PID symlink `lock` on Unix) must refuse writes cleanly before touching SQLite, leaving other adapters unaffected (pinned in Task 2).
4. **Unmanaged Windows/macOS Chromium personal PCs (ADR-0004):** Must default to `VerifyOnly` (`Inherited` when OS store is `Protected`, `Drifted` otherwise) and write ZERO Registry keys or Managed Preferences unless `--force-browser-policy` is explicitly passed (pinned in Task 3).
5. **Non-destructive ownership, `sudo` chown & logical restore:** Pre-existing user NSS trust entries and unrelated Chromium enterprise policies must never be overwritten or deleted; user-scope SQLite files (`cert9.db`) written under `sudo` must preserve `SUDO_USER:SUDO_GID` ownership (pinned in Task 2, Task 3 & Task 4).

---

## File Structure Overview (Phase 2)

```text
src/
├── RevokeCNCerts.Engines/
│   ├── RevokeCNCerts.Engines.csproj       # Add Microsoft.Data.Sqlite package reference
│   ├── Nss/
│   │   ├── NssKey4Reader.cs               # key4.db metadata['password'] PBE unwrap (PBES2 AES-256-CBC + legacy 3DES) & nssPrivate SDR/MAC key unwrap
│   │   ├── NssProfileLockChecker.cs       # Cross-platform profile lock detection (Win parent.lock exclusive probe, Unix lock symlink PID probe)
│   │   └── NssEngine.cs                   # cert9.db nssPublic + metaData HMAC-signed CKO_NSS_TRUST CRUD, Verify, Restore, baseline backup + sudo chown
│   └── Windows/
│       └── WindowsChromiumPolicyEngine.cs # Optional HKLM/HKCU Registry CADistrustedCertificates (--force-browser-policy only)
├── RevokeCNCerts.Adapters/
│   ├── Browsers/
│   │   ├── FirefoxProfileLocator.cs       # Discovers Firefox / LibreWolf / Zen profiles (native + Snap + Flatpak + SUDO_USER home)
│   │   ├── FirefoxAdapter.cs              # ExplicitDistrust Mutating adapter backed by NssEngine
│   │   ├── ChromiumAdapter.cs             # Win/macOS default VerifyOnly(Inherited) + optional --force-browser-policy; Linux standalone JSON
│   │   ├── SafariAdapter.cs               # macOS VerifyOnly(Inherited) backed by MacOsTrustEngine
│   │   └── LinuxUserNssAdapter.cs         # ~/.pki/nssdb ExplicitDistrust Mutating adapter backed by NssEngine
│   └── AdapterRegistry.cs                 # Register Phase 2 browser adapters statically
├── RevokeCNCerts.Cli/
│   ├── Composition/AppCompositionRoot.cs  # Wire NssEngine + WindowsChromiumPolicyEngine + browser adapters
│   └── Commands/                          # Add --force-browser-policy CLI option & UserConfig field
└── RevokeCNCerts.Tests/
    ├── Engines/NssEngineTests.cs          # Fixture cert9.db/key4.db (empty & locked primary password), HMAC sign/verify/restore, lock refusal
    ├── Adapters/FirefoxAdapterTests.cs    # Profile discovery, locked profile skip, PrimaryPasswordLocked, restore
    └── Adapters/ChromiumAndSafariAdapterTests.cs # Unmanaged Win/macOS Inherited, --force-browser-policy Registry/plist, Linux JSON, Safari, LinuxUserNss
```

---

### Task 1: `Microsoft.Data.Sqlite` Setup & `NssKey4Reader` (PBE Unwrap + Primary Password Detection)

**Files:**
- Modify: `src/RevokeCNCerts.Engines/RevokeCNCerts.Engines.csproj` (add `Microsoft.Data.Sqlite`)
- Create: `src/RevokeCNCerts.Engines/Nss/NssKey4Reader.cs`
- Test: `src/RevokeCNCerts.Tests/Engines/NssKey4ReaderTests.cs`

**Interfaces:**
- Consumes: .NET BCL (`System.Formats.Asn1`, `System.Security.Cryptography`), `Microsoft.Data.Sqlite`
- Produces:
  - `enum NssKeyStatus { Unlocked, PrimaryPasswordLocked, MissingOrCorrupt }`
  - `sealed record NssKeyMaterial(NssKeyStatus Status, byte[]? SigningKey, string? Details)`
  - `static class NssKey4Reader`:
    - `NssKeyMaterial TryReadEmptyPasswordKey(string key4DbPath)`
    - Supports both modern PBES2 (`1.2.840.113549.1.5.13` + PBKDF2 SHA-256/SHA-1 + AES-256-CBC with 14-byte `0x04 0x0E`-prefixed or 16-byte IV) and legacy `pbeWithSHA1And3-KeyTripleDES-CBC` (`1.2.840.113549.1.12.1.3`).
    - Verifies `metadata['password']` decrypts to ASCII `"password-check"`; unwraps `nssPrivate` row (`a102 = F8 00 00 ... 01`) to yield the signing key bytes.

- [ ] **Step 1: Add `Microsoft.Data.Sqlite` to `Engines.csproj` and write failing `NssKey4ReaderTests`**
  - Test synthetic `key4.db` with PBES2 AES-256-CBC empty password -> returns `Unlocked` with exact 24-byte/32-byte key.
  - Test synthetic `key4.db` encrypted with non-empty primary password `"secret123"` -> returns `PrimaryPasswordLocked` (Review Focus #2).
  - Test missing/corrupt `key4.db` -> returns `MissingOrCorrupt`.
- [ ] **Step 2: Run test to verify RED**
- [ ] **Step 3: Implement `NssKey4Reader`**
- [ ] **Step 4: Run Release tests to verify GREEN (0 warnings)**
- [ ] **Step 5: Commit**

---

### Task 2: `NssProfileLockChecker` & `NssEngine` (`cert9.db` HMAC-Authenticated Distrust)

**Files:**
- Create: `src/RevokeCNCerts.Engines/Nss/NssProfileLockChecker.cs`
- Create: `src/RevokeCNCerts.Engines/Nss/NssEngine.cs`
- Test: `src/RevokeCNCerts.Tests/Engines/NssEngineTests.cs`

**Interfaces:**
- Consumes: Task 1 (`NssKey4Reader`), `X509CertificateHelper`, `BaselineBackupManager`, `IFileOwnershipRestorer`
- Produces:
  - `interface INssProfileLockChecker { bool IsProfileLocked(string profileDir); }` + `DefaultNssProfileLockChecker`
  - `sealed record NssReadState(NssKeyStatus KeyStatus, IReadOnlySet<string> DistrustedSha256, string? Reason)`
  - `sealed class NssEngine(INssProfileLockChecker lockChecker, IFileOwnershipRestorer ownershipRestorer)`:
    - `NssReadState ReadDistrustedCerts(string profileDir)`
    - `IReadOnlyList<string> ApplyDistrust(string profileDir, IReadOnlyList<LoadedCertEntry> toAdd, IReadOnlyList<string> toRemoveSha256, BaselineBackupManager baselineBackup, string baselineDir, string adapterId, bool isUserScope)`
    - `void Restore(string profileDir, AdapterLedgerEntry owned, BaselineBackupManager baselineBackup, string baselineDir, bool rawBaseline, bool force, bool isUserScope)`
  - Writes `CKO_CERTIFICATE` + `CKO_NSS_TRUST` (`p,p,p` = `CKT_NSS_NOT_TRUSTED`) rows into `cert9.db` `nssPublic` AND valid PBMAC1 HMAC signatures into `key4.db` `metaData` matching real NSS softoken format (verified byte-for-byte against `libnss3-tools` `certutil` on Debian 12!).
  - Captures first-touch baseline copies of `cert9.db` and `key4.db`, enforces `PRAGMA journal_mode=DELETE` so no root-owned WAL/SHM lingers, and restores `SUDO_USER` ownership.

- [ ] **Step 1: Write failing `NssEngineTests` (Review Focus #1, #2, #3, #5)**
  - Empty-password profile: adds distrust cert + trust object + valid `metaData` HMAC rows; reads back as distrusted; preserves pre-existing user trust entries; removes only owned entries on `ToRemove` and `Restore`.
  - Primary-Password-locked profile: `ReadDistrustedCerts` returns `PrimaryPasswordLocked`; `ApplyDistrust` skips/refuses without touching `cert9.db`.
  - Locked profile (fake `INssProfileLockChecker` returning `true`): `ApplyDistrust` throws `AdapterOperationException` with zero SQLite writes.
- [ ] **Step 2: Run test to verify RED**
- [ ] **Step 3: Implement `NssProfileLockChecker` and `NssEngine` (exact HMAC schema verified against live `certutil` on Debian 12)**
- [ ] **Step 4: Run Release tests to verify GREEN**
- [ ] **Step 5: Commit**

---

### Task 3: `FirefoxProfileLocator`, `FirefoxAdapter` & `LinuxUserNssAdapter`

**Files:**
- Create: `src/RevokeCNCerts.Adapters/Browsers/FirefoxProfileLocator.cs`
- Create: `src/RevokeCNCerts.Adapters/Browsers/FirefoxAdapter.cs`
- Create: `src/RevokeCNCerts.Adapters/Browsers/LinuxUserNssAdapter.cs`
- Test: `src/RevokeCNCerts.Tests/Adapters/FirefoxAdapterTests.cs`

**Interfaces:**
- Consumes: Task 2 (`NssEngine`), `PathLayout.ResolveUserHome`, `ITargetAdapter`
- Produces:
  - `FirefoxProfileLocator`: discovers Firefox / LibreWolf / Zen profiles (`profiles.ini` + Snap/Flatpak roots + `SUDO_USER` home).
  - `FirefoxAdapter` (`Id = "browser-firefox"`, `Category = TargetCategory.Browser`, `SupportedPlatforms = ["all"]`, `SupportedScope = TargetScope.User`, `Mode = TargetMode.Mutating`, `TrustStoreModel = TrustStoreModel.ExplicitDistrust`)
  - `LinuxUserNssAdapter` (`Id = "browser-linux-nss"`, `Category = TargetCategory.Browser`, `SupportedPlatforms = ["linux"]`, `SupportedScope = TargetScope.User`, `Mode = TargetMode.Mutating`, `TrustStoreModel = TrustStoreModel.ExplicitDistrust`)

- [ ] **Step 1: Write failing `FirefoxAdapterTests` (multi-profile discovery, `PrimaryPasswordLocked` -> `VerifyStatus.Unsupported`, locked profile error isolation, `LinuxUserNssAdapter` `~/.pki/nssdb`)**
- [ ] **Step 2: Run test to verify RED**
- [ ] **Step 3: Implement `FirefoxProfileLocator`, `FirefoxAdapter`, and `LinuxUserNssAdapter`**
- [ ] **Step 4: Run Release tests to verify GREEN**
- [ ] **Step 5: Commit**

---

### Task 4: `WindowsChromiumPolicyEngine`, `ChromiumAdapter` & `SafariAdapter`

**Files:**
- Create: `src/RevokeCNCerts.Engines/Windows/WindowsChromiumPolicyEngine.cs`
- Create: `src/RevokeCNCerts.Adapters/Browsers/ChromiumAdapter.cs`
- Create: `src/RevokeCNCerts.Adapters/Browsers/SafariAdapter.cs`
- Test: `src/RevokeCNCerts.Tests/Adapters/ChromiumAndSafariAdapterTests.cs`

**Interfaces:**
- Consumes: `WindowsStoreEngine`, `MacOsTrustEngine`, `DeclarativeGeneratorEngine`, `BaselineBackupManager`, `IFileOwnershipRestorer`
- Produces:
  - `IWindowsChromiumPolicyStore` + `[SupportedOSPlatform("windows")] NativeWindowsChromiumPolicyStore` (reads/writes `CADistrustedCertificates` Registry list ONLY when `--force-browser-policy` is enabled).
  - `ChromiumAdapter` (`Id = "browser-chromium"`, `Category = TargetCategory.Browser`):
    - Windows/macOS default (`forceBrowserPolicy == false`): `Mode = TargetMode.VerifyOnly`, `Verify` checks OS store and returns `VerifyStatus.Inherited` (or `Drifted`), ZERO Registry/plist writes (ADR-0004, Review Focus #4).
    - Windows/macOS with `forceBrowserPolicy == true`: `Mode = TargetMode.Mutating`, writes Base64 DER list via Registry / non-destructive plist merge.
    - Linux system scope: `Mode = TargetMode.Mutating`, writes standalone `/etc/opt/chrome/policies/managed/revokecncerts.json` (plus detected Chromium/Edge/Brave/Vivaldi managed policy dirs) with Base64 DER JSON and deletes ONLY `revokecncerts.json` on `Restore`.
  - `SafariAdapter` (`Id = "browser-safari"`, `SupportedPlatforms = ["macos"]`, `Mode = TargetMode.VerifyOnly`): audits `MacOsTrustEngine` and returns `Inherited` or `Drifted`.

- [ ] **Step 1: Write failing `ChromiumAndSafariAdapterTests` (Review Focus #4 & #5)**
- [ ] **Step 2: Run test to verify RED**
- [ ] **Step 3: Implement `WindowsChromiumPolicyEngine`, `ChromiumAdapter`, and `SafariAdapter`**
- [ ] **Step 4: Run Release tests to verify GREEN**
- [ ] **Step 5: Commit**

---

### Task 5: Wire Phase 2 Adapters into `AdapterRegistry`, CLI (`--force-browser-policy`), NativeAOT & Live Firefox Verification

**Files:**
- Modify: `src/RevokeCNCerts.Core/Models/ConfigModels.cs` (add `bool ForceBrowserPolicy = false` on `UserConfig`)
- Modify: `src/RevokeCNCerts.Adapters/AdapterRegistry.cs`
- Modify: `src/RevokeCNCerts.Cli/Composition/AppCompositionRoot.cs`
- Modify: `src/RevokeCNCerts.Cli/Commands/CommandOptions.cs`
- Modify: `src/RevokeCNCerts.Cli/Commands/CommandRunner.cs`
- Modify: `src/RevokeCNCerts.Cli/Commands/CommandLineFactory.cs`
- Test: `src/RevokeCNCerts.Tests/Cli/Phase2CliIntegrationTests.cs`

- [ ] **Step 1: Write failing integration tests verifying `--force-browser-policy` flag wiring and browser adapters in `AdapterRegistry`**
- [ ] **Step 2: Run test to verify RED**
- [ ] **Step 3: Wire `NssEngine`, `FirefoxAdapter`, `ChromiumAdapter`, `SafariAdapter`, `LinuxUserNssAdapter`, and `--force-browser-policy`**
- [ ] **Step 4: Run full Release test suite + `win-x64` Full-Trim NativeAOT publish (0 IL2xxx/IL3xxx warnings)**
- [ ] **Step 5: Live Firefox / NSS verification on Debian 12 (`libnss3-tools` `certutil` + real `firefox-esr` headless/profile verification confirming `p,p,p` distrust is honored without `CKR_SIGNATURE_INVALID`)**
- [ ] **Step 6: Commit**
