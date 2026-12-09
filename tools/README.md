# RevokeCNCerts Catalog Build & Signing Tools

Offline maintainer tools implemented as [.NET 11 File-Based C# Apps](https://learn.microsoft.com/en-us/dotnet/core/sdk/file-based-apps) for building and cryptographically signing external `catalog/` releases from Mozilla CCADB records.

## Prerequisites
- .NET 11 SDK only (zero Python, zero external `openssl` CLI, zero third-party packages — pure .NET BCL crypto & X.509)

## 1. Generate an ECDSA P-256 Signing Keypair (Self-Hosted or Rotation)

```bash
dotnet tools/GenerateSigningKey.cs -- \
  --private-out ./signing-private.pem \
  --public-out  ./signing-public.pem
```

Keep `signing-private.pem` offline / in GitHub Actions secret storage; configure `catalog_public_key_pem` in `config.json` for self-hosted mirrors or register official keys in `CatalogSignatureVerifier.BuiltInOfficialPublicKeys`.

## 2. Build a Signed Catalog from Full Mozilla CCADB Records

Download Mozilla's full CCADB CSV (`AllCertificateRecordsCSVFormatv2`):
- `https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv2`

Run `BuildCatalog.cs` (or `./tools/BuildCatalog.cs` directly on Unix via shebang):

```bash
dotnet tools/BuildCatalog.cs -- \
  --ccadb-csv ./AllCertificateRecordsCSVFormatv2.csv \
  --serial 1 \
  --version 2026.12.09 \
  --key-id official-2026-primary \
  --signing-key ./signing-private.pem \
  --output ./catalog
```

### What `BuildCatalog.cs` Enforces
1. **Strict Taiwan (`C=TW`) Exclusion**: Parses X.509 Subject RDNs directly from ASN.1 DER (including multi-valued RDNs such as `O=TWCA+C=TW`) and excludes any Taiwanese CA (`Chunghwa Telecom` / `ePKI`, `TWCA`, `GRCA`) with a fail-closed post-check.
2. **Triple-Rule Matching & Cross-Signed CA Correlation**:
   - Pass 1 matches Mainland China (`cn`), Hong Kong / Macao (`hk_mo`), and `global_malicious` CAs by ASN.1 Subject Country + word-boundary CA Owner matching.
   - Pass 2 computes real DER `spki_sha256` for every certificate and automatically correlates **all cross-signed certificates** sharing the same `spki_sha256` (e.g., issued by DigiCert / GlobalSign / Sectigo) as standalone `cross_signed_ca` PEM entries.
3. **Full Integrity, Flat Release Archive & Offline Signature**: Reuses `RevokeCNCerts.Core` (`CoreJsonContext`, `X509CertificateHelper`, `CatalogLoader`) to emit `index.json`, `certs/<sha256>.pem`, `base-roots.pem`, `checksums.sha256`, deterministic `catalog.zip`, `release-manifest.json` (including `files_sha256["catalog.zip"]`), and RFC 3279 DER Base64 ECDSA P-256 `release-manifest.json.sig`. Upload the three flat files (`release-manifest.json`, `release-manifest.json.sig`, `catalog.zip`) directly to GitHub Releases for zero-subpath `revokecncerts db update`.
