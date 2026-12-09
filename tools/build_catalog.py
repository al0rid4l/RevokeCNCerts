#!/usr/bin/env python3
"""Build a signed RevokeCNCerts external catalog from Mozilla CCADB CSV records.

Correlates certificates by:
  1. Subject Country (CN / HK / MO) parsed via RFC 2253 (escaped commas & multi-valued RDNs)
  2. CA Owner attribution (Mainland China, Hong Kong/Macao, global_malicious) with word-boundary matching
  3. SubjectPublicKeyInfo SHA-256 (spki_sha256) cross-signed CA correlation

Strictly excludes Taiwan (C=TW) CAs (e.g., Chunghwa Telecom ePKI, TWCA, GRCA).
Requires only Python 3 stdlib + OpenSSL CLI (no third-party pip packages).
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from ccadb_rules import (
    STANDARD_PRESETS,
    ParsedCert,
    classify_primary_region,
    extract_countries_from_rfc2253,
    is_eligible_base_root,
    is_taiwan_cert,
    make_slug,
)

csv.field_size_limit(10 * 1024 * 1024)


def find_openssl() -> str:
    env_bin = os.environ.get("OPENSSL_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    found = shutil.which("openssl")
    if found:
        return found
    for fallback in (
        r"C:\Devtools\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Devtools\Msys2\usr\bin\openssl.exe",
    ):
        if Path(fallback).is_file():
            return fallback
    raise RuntimeError("openssl executable not found on PATH (set OPENSSL_BIN).")


def extract_pem_block(raw_text: str) -> Optional[str]:
    if not raw_text:
        return None
    cleaned = raw_text.strip().strip("'").strip('"')
    match = re.search(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        cleaned,
        re.S,
    )
    if not match:
        return None
    lines = [line.strip() for line in match.group(0).splitlines() if line.strip()]
    return "\n".join(lines) + "\n"


def parse_openssl_time(value: str) -> Tuple[str, dt.datetime]:
    text = re.sub(r"\s+", " ", value.strip())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%d %H:%M:%S %Z"):
        try:
            parsed = dt.datetime.strptime(text, fmt).replace(tzinfo=dt.timezone.utc)
            return parsed.strftime("%Y-%m-%dT%H:%M:%SZ"), parsed
        except ValueError:
            continue
    raise ValueError(f"Unrecognized OpenSSL certificate timestamp: '{value}'")


def parse_certificate(pem: str, openssl_bin: str) -> ParsedCert:
    b64 = "".join(
        line.strip() for line in pem.splitlines() if not line.startswith("-----")
    )
    der = base64.b64decode(b64)
    sha256 = hashlib.sha256(der).hexdigest().lower()
    sha1 = hashlib.sha1(der).hexdigest().lower()

    meta_out = subprocess.check_output(
        [
            openssl_bin,
            "x509",
            "-noout",
            "-subject",
            "-issuer",
            "-dates",
            "-pubkey",
            "-nameopt",
            "RFC2253",
        ],
        input=pem.encode("utf-8"),
        stderr=subprocess.DEVNULL,
    ).decode("utf-8", errors="replace")

    subject = ""
    issuer = ""
    not_before_str = ""
    not_after_str = ""
    not_after_dt: Optional[dt.datetime] = None
    pubkey_lines: List[str] = []
    in_pubkey = False

    for line in meta_out.splitlines():
        stripped = line.strip()
        if stripped.startswith("-----BEGIN PUBLIC KEY-----"):
            in_pubkey = True
            continue
        if stripped.startswith("-----END PUBLIC KEY-----"):
            in_pubkey = False
            continue
        if in_pubkey:
            pubkey_lines.append(stripped)
            continue
        if stripped.startswith("subject="):
            subject = stripped[len("subject="):].strip()
        elif stripped.startswith("issuer="):
            issuer = stripped[len("issuer="):].strip()
        elif stripped.startswith("notBefore="):
            not_before_str, _ = parse_openssl_time(stripped[len("notBefore="):])
        elif stripped.startswith("notAfter="):
            not_after_str, not_after_dt = parse_openssl_time(stripped[len("notAfter="):])

    if not pubkey_lines:
        raise ValueError(f"Failed to extract SPKI public key from certificate {sha256}")
    if not not_before_str or not_after_dt is None:
        raise ValueError(f"Failed to extract validity dates from certificate {sha256}")

    spki_der = base64.b64decode("".join(pubkey_lines))
    if not spki_der:
        raise ValueError(f"Empty SPKI DER extracted from certificate {sha256}")
    spki_sha256 = hashlib.sha256(spki_der).hexdigest().lower()
    countries = extract_countries_from_rfc2253(subject)

    return ParsedCert(
        pem=pem,
        der=der,
        sha256=sha256,
        sha1=sha1,
        spki_sha256=spki_sha256,
        subject=subject,
        issuer=issuer,
        countries=countries,
        not_before=not_before_str,
        not_after=not_after_str,
        not_after_dt=not_after_dt,
    )


def build_catalog(args: argparse.Namespace) -> None:
    openssl_bin = find_openssl()
    out_dir = Path(args.output).resolve()
    certs_dir = out_dir / "certs"
    certs_dir.mkdir(parents=True, exist_ok=True)
    # Remove stale PEM files when reusing an existing output directory.
    for old_pem in certs_dir.glob("*.pem"):
        old_pem.unlink()

    ccadb_rows: List[Tuple[Dict[str, str], ParsedCert]] = []
    csv_fieldnames: Set[str] = set()
    if args.ccadb_csv:
        with open(args.ccadb_csv, "r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.DictReader(fh)
            csv_fieldnames = set(reader.fieldnames or [])
            for row in reader:
                pem = extract_pem_block(row.get("PEM Info") or row.get("PEM") or "")
                if not pem:
                    continue
                parsed = parse_certificate(pem, openssl_bin)
                ccadb_rows.append((row, parsed))

    matched_by_sha: Dict[str, Tuple[dict, ParsedCert]] = {}
    spki_to_region_org: Dict[str, Tuple[str, str, bool]] = {}

    # Pass 1: Match by Subject Country + CA Owner (strictly excluding Taiwan C=TW).
    for row, parsed in ccadb_rows:
        owner = (row.get("CA Owner") or "").strip()
        name = (row.get("Certificate Name") or parsed.subject or parsed.sha256[:12]).strip()
        rec_type = (row.get("Certificate Record Type") or "").strip().lower()

        region = classify_primary_region(parsed, owner, name)
        if region is None:
            continue

        if parsed.is_self_signed and "intermediate" not in rec_type:
            category = "root_ca"
        elif "root" in rec_type and not parsed.is_self_signed:
            category = "cross_signed_ca"
        else:
            category = "intermediate_ca"

        entry = {
            "id": make_slug(region, name, parsed.sha256),
            "name": name,
            "org": owner or name,
            "sha256": parsed.sha256,
            "sha1": parsed.sha1,
            "spki_sha256": parsed.spki_sha256,
            "region": region,
            "category": category,
            "severity": "high",
            "tier": None,
            "platforms": ["all"],
            "not_before": parsed.not_before,
            "not_after": parsed.not_after,
            "cert_path": f"certs/{parsed.sha256}.pem",
            "source": "CCADB",
            "notes": f"Matched by Country/Owner ({rec_type or 'ccadb'})",
        }
        matched_by_sha[parsed.sha256] = (entry, parsed)

        is_root = category == "root_ca"
        existing_spki = spki_to_region_org.get(parsed.spki_sha256)
        if existing_spki is None or (is_root and not existing_spki[2]):
            spki_to_region_org[parsed.spki_sha256] = (region, owner or name, is_root)

    # Pass 2: Correlate cross-signed certificates sharing the same spki_sha256!
    for row, parsed in ccadb_rows:
        if parsed.sha256 in matched_by_sha:
            continue
        owner = (row.get("CA Owner") or "").strip()
        name = (row.get("Certificate Name") or parsed.subject or parsed.sha256[:12]).strip()
        if is_taiwan_cert(parsed, owner, name):
            continue
        if parsed.spki_sha256 not in spki_to_region_org:
            continue

        corr_region, corr_org, _ = spki_to_region_org[parsed.spki_sha256]
        entry = {
            "id": make_slug(f"{corr_region}-xsign", name, parsed.sha256),
            "name": name,
            "org": corr_org,
            "sha256": parsed.sha256,
            "sha1": parsed.sha1,
            "spki_sha256": parsed.spki_sha256,
            "region": corr_region,
            "category": "cross_signed_ca",
            "severity": "high",
            "tier": None,
            "platforms": ["all"],
            "not_before": parsed.not_before,
            "not_after": parsed.not_after,
            "cert_path": f"certs/{parsed.sha256}.pem",
            "source": "CCADB (spki_sha256 cross-sign correlation)",
            "notes": f"Correlated cross-signed certificate sharing SPKI {parsed.spki_sha256[:16]}...",
        }
        matched_by_sha[parsed.sha256] = (entry, parsed)

    # Optional Pass 3: Merge supplementary manual entries (with path-containment check).
    if args.manual_entries:
        manual_path = Path(args.manual_entries).resolve()
        manual_base = manual_path.parent
        manual_list = json.loads(manual_path.read_text(encoding="utf-8"))
        for item in manual_list:
            pem_file = (manual_base / item["pem_file"]).resolve()
            try:
                pem_file.relative_to(manual_base)
            except ValueError as exc:
                raise ValueError(f"Path traversal rejected in manual entry pem_file '{item['pem_file']}'.") from exc

            pem = extract_pem_block(pem_file.read_text(encoding="utf-8"))
            if not pem:
                raise ValueError(f"Invalid PEM in manual entry '{pem_file}'.")
            parsed = parse_certificate(pem, openssl_bin)
            if is_taiwan_cert(parsed, item.get("org", ""), item.get("name", "")):
                raise ValueError(f"Refusing Taiwan (C=TW) certificate in manual entries: {parsed.subject}")

            entry = {
                "id": item["id"],
                "name": item["name"],
                "org": item["org"],
                "sha256": parsed.sha256,
                "sha1": parsed.sha1,
                "spki_sha256": parsed.spki_sha256,
                "region": item["region"],
                "category": item["category"],
                "severity": item.get("severity", "medium"),
                "tier": item.get("tier"),
                "platforms": item.get("platforms", ["all"]),
                "not_before": parsed.not_before,
                "not_after": parsed.not_after,
                "cert_path": f"certs/{parsed.sha256}.pem",
                "source": item.get("source", "Manual"),
                "notes": item.get("notes", ""),
            }
            matched_by_sha[parsed.sha256] = (entry, parsed)

    # Fail-closed guard: verify zero Taiwan (C=TW) certificates entered the catalog.
    for _, parsed in matched_by_sha.values():
        if "TW" in parsed.countries:
            raise RuntimeError(f"Fail-closed violation: Taiwan certificate leaked into catalog: {parsed.subject}")

    # Write individual PEM files deterministically sorted by sha256.
    sorted_shas = sorted(matched_by_sha.keys())
    entries_json: List[dict] = []
    checksum_targets: List[str] = []

    for sha in sorted_shas:
        entry, parsed = matched_by_sha[sha]
        entries_json.append(entry)
        rel = f"certs/{sha}.pem"
        (out_dir / rel).write_bytes(parsed.pem.encode("utf-8"))
        checksum_targets.append(rel)

    # Build base-roots.pem (from --base-roots or active Mozilla-included Websites roots in CCADB CSV).
    base_roots_path = out_dir / "base-roots.pem"
    if args.base_roots:
        base_roots_path.write_bytes(Path(args.base_roots).read_bytes())
    else:
        has_moz_col = "Mozilla Status" in csv_fieldnames
        has_bits_col = "Trust Bits" in csv_fieldnames or "Trust Bits for Root Cert" in csv_fieldnames
        now_utc = dt.datetime.now(dt.timezone.utc)
        seen_roots: Set[str] = set()
        root_pems: List[str] = []
        for row, parsed in ccadb_rows:
            if is_eligible_base_root(row, parsed, has_moz_col, has_bits_col, now_utc):
                if parsed.sha256 not in seen_roots:
                    seen_roots.add(parsed.sha256)
                    root_pems.append(parsed.pem)
        base_roots_path.write_bytes("".join(root_pems).encode("utf-8"))

    # Write index.json.
    index_obj = {
        "schema_version": 1,
        "serial": args.serial,
        "presets": STANDARD_PRESETS,
        "entries": entries_json,
    }
    index_bytes = (json.dumps(index_obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    (out_dir / "index.json").write_bytes(index_bytes)

    # Write checksums.sha256 (index.json, base-roots.pem, and all certs/*.pem).
    all_hashed_files = ["index.json", "base-roots.pem", *checksum_targets]
    checksum_lines: List[str] = []
    manifest_hashes: Dict[str, str] = {}
    for rel in all_hashed_files:
        digest = hashlib.sha256((out_dir / rel).read_bytes()).hexdigest().lower()
        checksum_lines.append(f"{digest}  {rel}")
        if rel in ("index.json", "base-roots.pem"):
            manifest_hashes[rel] = digest

    checksums_bytes = ("\n".join(checksum_lines) + "\n").encode("utf-8")
    (out_dir / "checksums.sha256").write_bytes(checksums_bytes)
    manifest_hashes["checksums.sha256"] = hashlib.sha256(checksums_bytes).hexdigest().lower()

    # Build deterministic catalog.zip for flat-asset hosts (e.g. GitHub Releases).
    archive_path = out_dir / "catalog.zip"
    archive_files = ["index.json", "base-roots.pem", "checksums.sha256", *checksum_targets]
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel in archive_files:
            info = zipfile.ZipInfo(filename=rel, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            zf.writestr(info, (out_dir / rel).read_bytes())
    manifest_hashes["catalog.zip"] = hashlib.sha256(archive_path.read_bytes()).hexdigest().lower()

    # Write release-manifest.json.
    manifest_obj = {
        "schema_version": 1,
        "version": args.version,
        "serial": args.serial,
        "key_id": args.key_id,
        "published_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files_sha256": manifest_hashes,
    }
    manifest_bytes = (json.dumps(manifest_obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    manifest_path = out_dir / "release-manifest.json"
    manifest_path.write_bytes(manifest_bytes)

    # Sign release-manifest.json with ECDSA P-256 (RFC 3279 DER -> Base64).
    if args.signing_key:
        with tempfile.NamedTemporaryFile(delete=False) as sig_tmp:
            sig_tmp_path = Path(sig_tmp.name)
        try:
            subprocess.check_call(
                [
                    openssl_bin,
                    "dgst",
                    "-sha256",
                    "-sign",
                    str(Path(args.signing_key).resolve()),
                    "-out",
                    str(sig_tmp_path),
                    str(manifest_path),
                ],
                stderr=subprocess.DEVNULL,
            )
            sig_b64 = base64.b64encode(sig_tmp_path.read_bytes()).decode("ascii") + "\n"
            (out_dir / "release-manifest.json.sig").write_text(sig_b64, encoding="ascii")
        finally:
            sig_tmp_path.unlink(missing_ok=True)

    print(
        f"Built catalog serial={args.serial} entries={len(entries_json)} "
        f"(signed={bool(args.signing_key)}) -> {out_dir}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build signed RevokeCNCerts catalog from CCADB CSV.")
    parser.add_argument("--ccadb-csv", help="Path to Mozilla CCADB AllCertificateRecordsCSVFormatv2 CSV file.")
    parser.add_argument("--base-roots", help="Optional path to Mozilla included roots PEM for base-roots.pem.")
    parser.add_argument("--manual-entries", help="Optional JSON file with supplementary local_ca/org_tls/code_signing entries.")
    parser.add_argument("--serial", type=int, required=True, help="Monotonically increasing catalog serial (> 0).")
    parser.add_argument("--version", default=dt.datetime.now(dt.timezone.utc).strftime("%Y.%m.%d"), help="Catalog version string.")
    parser.add_argument("--key-id", default="official-2026-primary", help="Signing key_id in release-manifest.json.")
    parser.add_argument("--signing-key", help="Optional ECDSA P-256 private key PEM to sign release-manifest.json.")
    parser.add_argument("--output", required=True, help="Output catalog directory.")
    args = parser.parse_args()

    if args.serial <= 0:
        raise ValueError("--serial must be > 0")
    if not args.ccadb_csv and not args.manual_entries:
        raise ValueError("Provide at least one of --ccadb-csv or --manual-entries.")

    build_catalog(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
