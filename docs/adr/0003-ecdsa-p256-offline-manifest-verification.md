# Verify Online Catalog Updates With Offline ECDSA P-256 Keys and Monotonic Serial

RevokeCNCerts defends against TLS MITM by untrusted CAs, yet users often run `db update` on a fresh PC *before* blocking those CAs or through custom mirrors. Relying solely on HTTPS plus same-origin SHA-256 checksums allows a MITM attacker to replace both the catalog and checksums simultaneously. Online updates therefore verify a detached ECDSA P-256 signature (`release-manifest.json.sig`) against embedded `key_id`-indexed public keys (pure .NET BCL `ECDsa`, zero third-party crypto dependencies) and reject any manifest with a lower monotonic `serial` unless `--allow-downgrade` is specified.

## Considered Options

- **HTTPS + SHA-256 checksums only**: Vulnerable to pre-revocation TLS MITM or compromised mirrors.
- **Ed25519**: Requires an additional third-party cryptography NuGet package in .NET, expanding supply-chain surface for no security advantage over NIST P-256 here.

## Consequences

- Official releases require an offline signing step and maintaining a primary + standby rotation `key_id` pair.
- Flat asset hosts such as GitHub Releases distribute a single deterministic `catalog.zip` (hash-pinned inside `release-manifest.json` and hosted on a dedicated rolling `catalog-latest` tag decoupled from CLI `v*` releases), while `CatalogUpdater` enforces ZipSlip / Zip Bomb bounds and retains per-file fallback for custom static directory mirrors.
- Custom mirrors can supply their own ECDSA P-256 public key in `config.json` or explicitly opt out (`verify_signature: false`) with a visible warning.
