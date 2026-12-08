# Default Unmanaged Windows and macOS Chromium Browsers to OS-Inherited Verification

On unmanaged personal Windows and macOS machines (not AD domain-joined and not MDM-enrolled), Chrome/Chromium ignores sensitive enterprise certificate policies written to `HKLM\Software\Policies` or `/Library/Managed Preferences/` while still displaying a "Managed by your organization" banner, whereas Chrome Root Store already natively honors Windows `LocalMachine\Disallowed` and macOS Admin Trust Settings `deny`. Chromium adapters on Windows and macOS therefore default to `VerifyOnly(Inherited)` from the OS store, reserving policy writes for Linux (`/etc/.../policies/managed/revokecncerts.json`) and explicit `--force-browser-policy` opt-in on managed endpoints.

## Considered Options

- **Always writing Chromium enterprise policies on Windows/macOS**: Produces false confidence on personal PCs (policies ignored) and degrades UX with bogus enterprise-managed banners.

## Consequences

- Personal Windows/macOS users get real Chrome Root Store protection via the OS store with zero bogus management warnings.
- Future contributors will not mistakenly "fix" missing Windows Registry / macOS plist policy writes on unmanaged machines.
