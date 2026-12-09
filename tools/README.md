# RevokeCNCerts Catalog Build & Signing Tools

Offline maintainer scripts for building and cryptographically signing external `catalog/` releases from Mozilla CCADB records.

## Prerequisites
- Python 3.10+ (standard library only, zero `pip` packages)
- `openssl` CLI on `PATH` (or `OPENSSL_BIN` environment variable)

## 1. Generate an ECDSA P-256 Signing Keypair (Self-Hosted or Rotation)

```bash
python3 tools/generate_signing_key.py \
  --private-out ./signing-private.pem \
  --public-out  ./signing-public.pem
```

Keep `signing-private.pem` offline / in GitHub Actions secret storage; configure `catalog_public_key_pem` in `config.json` for self-hosted mirrors or register official keys in `CatalogSignatureVerifier.BuiltInOfficialPublicKeys`.

## 2. Build a Signed Catalog from Full Mozilla CCADB Records

Download Mozilla's full CCADB CSV (`AllCertificateRecordsCSVFormatv2`):
- `https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv2`

Run `build_catalog.py`:

```bash
python3 tools/build_catalog.py \
  --ccadb-csv ./AllCertificateRecordsCSVFormatv2.csv \
  --serial 1 \
  --version 2026.12.09 \
  --key-id official-2026-primary \
  --signing-key ./signing-private.pem \
  --output ./catalog
```

### What `build_catalog.py` Enforces
1. **Strict Taiwan (`C=TW`) Exclusion**: Any certificate whose X.509 Subject has `C=TW` or belongs to Taiwanese CAs (`Chunghwa Telecom` / `ePKI`, `TWCA`, `GRCA`) is excluded with a fail-closed post-check.
2. **Triple-Rule Matching & Cross-Signed CA Correlation**:
   - Pass 1 matches Mainland China (`cn`), Hong Kong / Macao (`hk_mo`), and `global_malicious` CAs by X.509 Subject Country + CA Owner.
   - Pass 2 computes real DER `spki_sha256` for every certificate and automatically correlates **all cross-signed certificates** sharing the same `spki_sha256` (e.g., issued by DigiCert / GlobalSign / Sectigo) as standalone `cross_signed_ca` PEM entries.
3. **Full Integrity, Flat Release Archive & Offline Signature**: Emits `index.json`, `certs/<sha256>.pem`, `base-roots.pem`, `checksums.sha256`, deterministic `catalog.zip`, `release-manifest.json` (including `files_sha256["catalog.zip"]`), and RFC 3279 DER Base64 ECDSA P-256 `release-manifest.json.sig`. Upload the three flat files (`release-manifest.json`, `release-manifest.json.sig`, `catalog.zip`) directly to GitHub Releases for zero-subpath `revokecncerts db update`.
