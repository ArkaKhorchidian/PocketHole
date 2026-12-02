#!/usr/bin/env python3
"""Create the update-signing key pair (ECDSA P-256).

  private key -> tools/keys/update_signing_key.pem   (git-ignored; store it as
                                                      the PH_SIGNING_KEY secret)
  public key  -> firmware/main/update_pubkey.pem     (committed; built into
                                                      the firmware)

Devices only accept manifests signed with the matching private key, so keep
it secret and keep a backup: losing it means re-flashing every device over USB
to change keys.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

REPO = Path(__file__).resolve().parent.parent.parent
PRIV = REPO / "tools" / "keys" / "update_signing_key.pem"
PUB = REPO / "firmware" / "main" / "update_pubkey.pem"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--priv", type=Path, default=PRIV)
    ap.add_argument("--pub", type=Path, default=PUB)
    ap.add_argument("--force", action="store_true", help="overwrite an existing private key")
    a = ap.parse_args()

    if a.priv.exists() and not a.force:
        sys.exit(f"{a.priv} exists; refusing to overwrite (use --force if you really mean it)")
    key = ec.generate_private_key(ec.SECP256R1())
    a.priv.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(a.priv, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    a.pub.parent.mkdir(parents=True, exist_ok=True)
    a.pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo))
    print(f"private key: {a.priv} (keep secret)\npublic key:  {a.pub}")


if __name__ == "__main__":
    main()
