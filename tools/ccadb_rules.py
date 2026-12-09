"""CCADB certificate classification rules, RFC 2253 DN parser, and Mozilla root filters.

Strictly excludes Taiwan (C=TW) CAs (e.g., Chunghwa Telecom ePKI, TWCA, GRCA).
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

TAIWAN_OWNER_PATTERNS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bchunghwa\s+telecom\b",
        r"\bepki\b",
        r"\btaiwan-ca\b",
        r"\btwca\b",
        r"\bgovernment\s+root\s+certification\s+authority\b",
        r"\bgrca\b",
    )
)

CN_OWNER_PATTERNS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bchina\s+financial\s+certification\s+authority\b",
        r"\bcfca\b",
        r"\bguangdong\s+certificate\s+authority\b",
        r"\bglobal\s+digital\s+cybersecurity\s+authority\b",
        r"\bgdca\b",
        r"\bshanghai\s+electronic\s+certification\b",
        r"\bsheca\b",
        r"\bunitrust\b",
        r"\bitruschina\b",
        r"\bvtrus\b",
        r"\bbeijing\s+digital\s+certificate\b",
        r"\bbeijing\s+certificate\s+authority\b",
        r"\bbjca\b",
        r"\bchina\s+internet\s+network\s+information\s+center\b",
        r"\bcnnic\b",
        r"\bwosign\b",
        r"\bstartcom\b",
        r"\bwotrus\b",
        r"\bsrca\b",
        r"\boscca\b",
    )
)

HK_MO_OWNER_PATTERNS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bhongkong\s+post\b",
        r"\bcertizen\b",
        r"\bdigi-sign\b",
        r"\bmacao\s+post\b",
        r"\besigntrust\b",
    )
)

GLOBAL_MALICIOUS_OWNER_PATTERNS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bdarkmatter\b",
        r"\buae\s+gov\b",
        r"\bqaznet\b",
        r"\bt[uü]rktrust\b",
        r"\bsuperfish\b",
        r"\bblue\s+coat\b",
    )
)

STANDARD_PRESETS = {
    "balanced": {
        "regions": ["cn", "global_malicious"],
        "categories": [
            "root_ca",
            "cross_signed_ca",
            "intermediate_ca",
            "org_tls",
            "code_signing",
        ],
        "code_signing_tiers": ["intrusive"],
    },
    "strict": {
        "regions": ["cn", "hk_mo", "global_malicious"],
        "categories": [
            "root_ca",
            "cross_signed_ca",
            "intermediate_ca",
            "local_ca",
            "org_tls",
            "code_signing",
        ],
        "code_signing_tiers": ["intrusive", "bigtech"],
    },
    "ca-only": {
        "regions": ["cn", "global_malicious"],
        "categories": [
            "root_ca",
            "cross_signed_ca",
            "intermediate_ca",
            "org_tls",
        ],
        "code_signing_tiers": [],
    },
}


@dataclass(frozen=True)
class ParsedCert:
    pem: str
    der: bytes
    sha256: str
    sha1: str
    spki_sha256: str
    subject: str
    issuer: str
    countries: Tuple[str, ...]
    not_before: str
    not_after: str
    not_after_dt: dt.datetime

    @property
    def is_self_signed(self) -> bool:
        return self.subject == self.issuer


def _split_unescaped(text: str, sep: str) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    escaped = False
    for ch in text:
        if escaped:
            buf.append("\\")
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == sep:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if escaped:
        buf.append("\\")
    parts.append("".join(buf))
    return parts


def _unescape_rfc2253_value(val: str) -> str:
    val = val.strip()
    if val.startswith("#"):
        # Hex-encoded DER OCTET/PrintableString value: decode ASCII/UTF-8 bytes if printable.
        try:
            raw = bytes.fromhex(val[1:])
            if len(raw) >= 2 and raw[0] in (0x13, 0x0C, 0x16):
                return raw[2:].decode("utf-8", errors="ignore").strip()
        except ValueError:
            pass
    out: List[str] = []
    i = 0
    while i < len(val):
        if val[i] == "\\" and i + 1 < len(val):
            out.append(val[i + 1])
            i += 2
        else:
            out.append(val[i])
            i += 1
    return "".join(out).strip()


def extract_countries_from_rfc2253(dn: str) -> Tuple[str, ...]:
    countries: List[str] = []
    for rdn in _split_unescaped(dn, ","):
        for ava in _split_unescaped(rdn.strip(), "+"):
            item = ava.strip()
            eq = item.find("=")
            if eq <= 0:
                continue
            attr = item[:eq].strip().upper()
            if attr in ("C", "2.5.4.6"):
                val = _unescape_rfc2253_value(item[eq + 1 :]).upper()
                if val and val not in countries:
                    countries.append(val)
    return tuple(countries)


def _matches_any(patterns: Tuple[re.Pattern[str], ...], text: str) -> bool:
    return any(p.search(text) is not None for p in patterns)


def is_taiwan_cert(cert: ParsedCert, owner: str, name: str) -> bool:
    if "TW" in cert.countries:
        return True
    combined = f"{owner} {name} {cert.subject}"
    return _matches_any(TAIWAN_OWNER_PATTERNS, combined)


def classify_primary_region(cert: ParsedCert, owner: str, name: str) -> Optional[str]:
    if is_taiwan_cert(cert, owner, name):
        return None
    combined = f"{owner} {name}"
    if _matches_any(GLOBAL_MALICIOUS_OWNER_PATTERNS, combined):
        return "global_malicious"
    if any(c in ("HK", "MO") for c in cert.countries) or _matches_any(HK_MO_OWNER_PATTERNS, combined):
        return "hk_mo"
    if "CN" in cert.countries or _matches_any(CN_OWNER_PATTERNS, combined):
        return "cn"
    return None


def make_slug(prefix: str, name: str, sha256: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:36]
    return f"{prefix}-{slug or 'cert'}-{sha256[:8]}"


def is_eligible_base_root(
    row: Dict[str, str],
    parsed: ParsedCert,
    has_mozilla_status_col: bool,
    has_trust_bits_col: bool,
    now_utc: dt.datetime,
) -> bool:
    rec_type = (row.get("Certificate Record Type") or "").strip().lower()
    rev_status = (row.get("Revocation Status") or "").strip().lower()
    is_revoked = rev_status in ("revoked", "parent cert revoked")
    if not parsed.is_self_signed or "intermediate" in rec_type or is_revoked:
        return False
    if parsed.not_after_dt <= now_utc:
        return False
    if has_mozilla_status_col:
        moz_status = (row.get("Mozilla Status") or "").strip().lower()
        if moz_status != "included":
            return False
    if has_trust_bits_col:
        bits = (row.get("Trust Bits") or row.get("Trust Bits for Root Cert") or "").strip().lower()
        if "websites" not in bits:
            return False
    return True
