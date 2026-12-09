#!/usr/bin/env python3
"""Generate an ECDSA P-256 keypair for signing RevokeCNCerts catalog releases."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path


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


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate ECDSA P-256 signing keypair for RevokeCNCerts catalogs.")
    parser.add_argument("--private-out", required=True, help="Output path for PKCS#8/SEC1 private key PEM.")
    parser.add_argument("--public-out", required=True, help="Output path for SubjectPublicKeyInfo public key PEM.")
    args = parser.parse_args()

    openssl_bin = find_openssl()
    priv = Path(args.private_out).resolve()
    pub = Path(args.public_out).resolve()
    priv.parent.mkdir(parents=True, exist_ok=True)
    pub.parent.mkdir(parents=True, exist_ok=True)

    subprocess.check_call(
        [openssl_bin, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)],
        stderr=subprocess.DEVNULL,
    )
    subprocess.check_call(
        [openssl_bin, "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        stderr=subprocess.DEVNULL,
    )
    print(f"Generated ECDSA P-256 keypair:\n  private: {priv}\n  public:  {pub}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
