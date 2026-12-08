# RevokeCNCerts

A cross-platform personal PC security tool that blocks untrusted Mainland China, Hong Kong/Macao, and globally known malicious certificates across operating systems, browsers, language runtimes, and common software.

## Language

### Trust Operations

**Distrust**:
An explicit client-side rejection rule added to an **Explicit-Distrust Store** so any certificate chain traversing the matched certificate or public key fails validation, even if signed by an otherwise trusted root.
_Avoid_: Revocation (when referring to client-side action rather than CA-issued CRL/OCSP), Ban

**Anchor Removal**:
Deleting a matching root certificate from a **Positive-Trust-Only Store** so chains terminating at that root are no longer trusted.
_Avoid_: Distrust, Uninstalling

**Baseline Restore**:
A single one-click reversal that undoes all **Distrust** and **Anchor Removal** changes ever applied by RevokeCNCerts, returning the machine to its pre-tool initial state.
_Avoid_: Snapshot rollback, Incremental undo

### Trust Stores & Verification

**Trust Store**:
A certificate repository or policy mechanism consulted by an OS, browser, runtime, or application to decide whether a TLS or code-signing certificate is trusted.
_Avoid_: Cert folder, Keystore (as a generic catch-all)

**Explicit-Distrust Store**:
A **Trust Store** capable of expressing negative trust assertions for any root, **Cross-Signed Certificate**, intermediate CA, or leaf certificate without removing unrelated upstream roots.
_Avoid_: Blacklist store

**Positive-Trust-Only Store**:
A **Trust Store** that only holds a flat list of trusted root anchors and cannot reject a specific subordinate or **Cross-Signed Certificate** without removing its parent root.
_Avoid_: Whitelist store, Read-only store

**Partial Protection**:
A verification outcome for a **Positive-Trust-Only Store** where all applicable roots have been removed via **Anchor Removal**, while subordinate intermediates and cross-signed entries that the store cannot express are transparently reported as uncovered.
_Avoid_: Protected, Failed

**Drift**:
A mismatch where one or more applicable entries from the active **Desired Policy** are missing from or reverted in a **Trust Store** (for example, after a runtime upgrade or new browser profile creation).
_Avoid_: Corruption, Error

### Certificates & Policy

**Cross-Signed Certificate**:
A CA certificate carrying the same subject identity and public key as a target root CA, but signed by a different parent root CA so its binary hash differs from the self-signed root.
_Avoid_: Duplicate cert, Intermediate alias

**Catalog**:
The external, cryptographically verified dataset of target certificates, metadata tags, presets, and baseline trusted roots distributed independently of application code.
_Avoid_: Database, Rule list, Hardcoded certs

**Preset**:
A named shorthand in the **Catalog** that initializes a combination of region, certificate category, and code-signing tier selections for the **Desired Policy**.
_Avoid_: Mode, Profile

**Allowlist**:
User-defined per-certificate or per-organization exceptions in the **Desired Policy** that take precedence over every **Preset** and prevent matching entries from being blocked.
_Avoid_: Whitelist, Ignore list

**Desired Policy**:
The single authoritative specification of what the user wants blocked—combining **Preset** defaults, orthogonal overrides, and **Allowlist** exceptions.
_Avoid_: Runtime state, Last args

**Ownership Ledger**:
The machine-maintained record of exactly which entries RevokeCNCerts itself wrote or removed in each **Trust Store**, ensuring reconciliation and **Baseline Restore** never alter pre-existing user or OS distrust entries.
_Avoid_: Config, Backup manifest
