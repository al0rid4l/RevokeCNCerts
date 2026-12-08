# Use config.json as Single Policy Source and OwnedLedger Logical Undo for Baseline Restore

Desired policy (preset, orthogonal switches, allowlist) lives solely in `config.json`, while `state.json` stores only machine ownership state (`OwnedLedger` and archived DER certificates). `apply` persists confirmed effective policy back to `config.json` (unless `--no-save`) so scheduled `sync` never silently reverts user choices, and one-click `restore` performs logical undo via `OwnedLedger` rather than overwriting target files from snapshots (keeping a first-touch `baseline/` copy strictly as a `--raw-baseline` disaster fallback).

## Considered Options

- **Multi-snapshot incremental rollback (`restore --snapshot <id>`)**: Complex out-of-order rollback semantics unnecessary for personal PC users who want a clean one-click reset.
- **Restoring raw backed-up files by default**: Overwrites legitimate Firefox certificates, JDK updates, or `apt` CA updates accumulated months after initial `apply`.
- **Storing last `DesiredProfile` separately in `state.json`**: Creates two conflicting sources of truth whenever the user manually edits `config.json`.

## Consequences

- `restore` safely returns the machine to its pre-RevokeCNCerts state without clobbering unrelated user or OS updates made after `apply`.
- Every mutating adapter must support exact per-entry removal (and re-import from archived DER for positive-trust-only stores like JVM `cacerts`).
