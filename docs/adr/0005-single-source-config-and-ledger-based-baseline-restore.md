# Use config.json as Single Policy Source and OwnedLedger Logical Undo for Baseline Restore

Desired policy (preset, orthogonal switches, allowlist) lives solely in `config.json`, while `state.json` stores only machine ownership state (`OwnedLedger` and archived DER certificates). `apply` persists confirmed effective policy back to `config.json` (unless `--no-save`) so scheduled `sync` never silently reverts user choices, and one-click `restore` performs logical undo via `OwnedLedger` rather than overwriting target files from snapshots (keeping a first-touch `baseline/` copy strictly as a `--raw-baseline` disaster fallback).

State ledgers (`state.json`) and first-touch baselines (`baseline/`) are strictly partitioned by each target instance's actual scope (`TargetInstance.Scope`): `System` instances always use system storage paths and `User` instances always use user storage paths (restoring `SUDO_USER` ownership under `sudo`), even when invoked via `--scope all`. Furthermore, `restore` unconditionally removes any registered scheduled sync task for the requested scope—even when an individual adapter fails (e.g., due to a running browser lock)—so background `sync --quiet` can never resurrect policy on already-restored targets.

## Considered Options

- **Multi-snapshot incremental rollback (`restore --snapshot <id>`)**: Complex out-of-order rollback semantics unnecessary for personal PC users who want a clean one-click reset.
- **Restoring raw backed-up files by default**: Overwrites legitimate Firefox certificates, JDK updates, or `apt` CA updates accumulated months after initial `apply`.
- **Storing last `DesiredProfile` separately in `state.json`**: Creates two conflicting sources of truth whenever the user manually edits `config.json`.
- **Storing all `--scope all` targets in a single system `state.json` / `baseline/`**: Splits user-target history across system and user ledgers, breaking non-elevated `restore --scope user`, cross-scope `ToRemove` reconciliation, and first-touch baseline integrity.

## Consequences

- `restore` safely returns the machine to its pre-RevokeCNCerts state without clobbering unrelated user or OS updates made after `apply`, and cannot be undone later by a lingering scheduled task.
- System and user ledgers/baselines never collide regardless of whether `apply`/`sync`/`restore` runs as `--scope all` or `--scope user` (with automatic migration of legacy `v0.1.0`–`v0.1.2` user-scoped entries left in the system ledger).
- Every mutating adapter must support exact per-entry removal (with explicit ownership markers for shared env/config keys and archived DER re-import for positive-trust-only stores like JVM `cacerts`).
