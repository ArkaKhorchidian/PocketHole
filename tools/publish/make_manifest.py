#!/usr/bin/env python3
"""Stage update artifacts and write the signed manifest devices download.

Output directory gets versioned copies (blocklist-<serial>.bin,
model-<serial>.bin, firmware-<version>.bin) and manifest.txt, whose last line
is "sig <hex DER ECDSA P-256 over SHA-256 of everything before it>". One file,
so it is replaced atomically. Upload the artifacts first and the manifest
last, so a device never sees a manifest pointing at a file that isn't there.

Artifacts not given on the command line are carried over from --prev (the
currently published manifest), e.g. when the firmware didn't change.

  make_manifest.py --base-url https://github.com/OWNER/REPO/releases/download/updates \\
      --blocklist firmware/blocklist/blocklist.bin --model firmware/model/model.bin \\
      --prev old/manifest.txt --out dist/
  # signing key: --key path, or the PEM in $PH_SIGNING_KEY
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import struct
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

HEADER = "pockethole-manifest 1"


def serial_of(path: Path, kind: str) -> int:
    data = path.read_bytes()
    if kind == "blocklist":
        if data[:4] != b"PHBL":
            sys.exit(f"{path}: not a blocklist image")
        return struct.unpack_from("<I", data, 20)[0]
    if data[:4] != b"PHML":
        sys.exit(f"{path}: not a model image")
    return struct.unpack_from("<I", data, 36)[0]


def artifact_line(kind: str, ident: str, path: Path, base_url: str, out: Path) -> str:
    ext = path.suffix or ".bin"
    name = f"{kind}-{ident}{ext}"
    shutil.copyfile(path, out / name)
    data = path.read_bytes()
    return f"{kind} {ident} {len(data)} {hashlib.sha256(data).hexdigest()} {base_url.rstrip('/')}/{name}"


def load_key(path: str | None):
    pem = Path(path).read_bytes() if path else os.environ.get("PH_SIGNING_KEY", "").encode()
    if not pem.strip():
        sys.exit("no signing key: pass --key or set PH_SIGNING_KEY")
    return serialization.load_pem_private_key(pem, password=None)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--blocklist", type=Path)
    ap.add_argument("--model", type=Path)
    ap.add_argument("--firmware", type=Path)
    ap.add_argument("--firmware-version")
    ap.add_argument("--prev", type=Path, help="current manifest.txt, for carried-over lines and seq")
    ap.add_argument("--key", help="PEM private key file (default: $PH_SIGNING_KEY)")
    ap.add_argument("--seq", type=int, help="override sequence number (default: previous + 1)")
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)

    prev_lines, prev_seq = {}, 0
    if a.prev and a.prev.exists():
        for line in a.prev.read_text().splitlines():
            key, _, rest = line.partition(" ")
            if key == "sig":
                continue
            if key == "seq":
                prev_seq = int(rest)
            elif key in ("blocklist", "model", "firmware"):
                prev_lines[key] = line

    lines = {}
    if a.blocklist:
        lines["blocklist"] = artifact_line("blocklist", str(serial_of(a.blocklist, "blocklist")),
                                           a.blocklist, a.base_url, a.out)
    if a.model:
        lines["model"] = artifact_line("model", str(serial_of(a.model, "model")), a.model, a.base_url, a.out)
    if a.firmware:
        if not a.firmware_version:
            sys.exit("--firmware needs --firmware-version")
        lines["firmware"] = artifact_line("firmware", a.firmware_version, a.firmware, a.base_url, a.out)
    for kind in ("blocklist", "model", "firmware"):
        if kind not in lines and kind in prev_lines:
            lines[kind] = prev_lines[kind]  # unchanged; file already published

    seq = a.seq if a.seq is not None else prev_seq + 1
    body = "\n".join([HEADER, f"seq {seq}", f"issued {int(time.time())}",
                      *[lines[k] for k in ("blocklist", "model", "firmware") if k in lines]]) + "\n"
    key = load_key(a.key)
    sig = key.sign(body.encode(), ec.ECDSA(hashes.SHA256()))
    key.public_key().verify(sig, body.encode(), ec.ECDSA(hashes.SHA256()))  # sanity
    (a.out / "manifest.txt").write_text(body + f"sig {sig.hex()}\n")
    print(body, end="")
    print(f"signed manifest seq {seq} -> {a.out}/manifest.txt")


if __name__ == "__main__":
    main()
