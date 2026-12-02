#!/usr/bin/env python3
"""Build PocketHole's flash blocklist image.

Merges public blocklists into a sorted array of 64-bit FNV-1a domain hashes
that the firmware memory-maps from the "blocklist" flash partition.

Accepted input formats (auto-detected per line):
  hosts      0.0.0.0 ads.example.com      127.0.0.1 ads.example.com
  domains    ads.example.com               *.ads.example.com
  adblock    ||ads.example.com^            @@||ok.example.com^ (exception)
Adblock rules with paths, options or wildcards are skipped: DNS can only
block whole host names.

Because the device blocks a listed domain *and all of its subdomains*, any
entry whose parent is also listed is redundant and dropped.

Image layout (little-endian):
  0   char[4]  magic "PHBL"
  4   u16      format version (1)
  6   u16      header size (32)
  8   u32      hash count
  12  u32      build time (unix seconds)
  16  u32      CRC-32 (IEEE) of the hash array
  20  u32      list serial (for future OTA updates)
  24  u8[8]    reserved, zero
  32  u64[n]   hashes, ascending, unique

Usage:
  tools/build_blocklist.py                       # default sources -> firmware/blocklist/blocklist.bin
  tools/build_blocklist.py --source my.txt --source https://...
  tools/build_blocklist.py --empty               # header only (device uses built-in list)
"""

from __future__ import annotations

import argparse
import re
import shutil
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zlib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO / "firmware" / "blocklist" / "blocklist.bin"
DEFAULT_ALLOW = REPO / "tools" / "allowlist.txt"

DEFAULT_SOURCES = [
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    "https://big.oisd.nl/domainswild",
    "https://easylist.to/easylist/easyprivacy.txt",
    "https://easylist.to/easylist/easylist.txt",
]

MAGIC = b"PHBL"
VERSION = 1
HEADER = struct.Struct("<4sHHIIII8x")
assert HEADER.size == 32

PARTITIONS_CSV = REPO / "firmware" / "partitions.csv"


def partition_size(name: str = "blocklist") -> int:
    """Read the blocklist partition size from firmware/partitions.csv."""
    for line in PARTITIONS_CSV.read_text().splitlines():
        cols = [c.strip() for c in line.split("#", 1)[0].split(",")]
        if len(cols) >= 5 and cols[0] == name:
            return int(cols[4], 0)
    raise SystemExit(f"no '{name}' partition in {PARTITIONS_CSV}")


PARTITION_SIZE = partition_size()
CAPACITY = (PARTITION_SIZE - HEADER.size) // 8

FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK64 = (1 << 64) - 1

LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
HOSTS_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1", "0", "::0"}
JUNK = {"localhost", "localhost.localdomain", "local", "broadcasthost",
        "ip6-localhost", "ip6-loopback", "0.0.0.0"}


def fnv1a64(domain: str) -> int:
    """Must match hashset_hash() in components/pocketcore/src/hashset.c."""
    h = FNV_OFFSET
    for b in domain.encode("ascii"):
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h


def normalize(name: str) -> str | None:
    name = name.strip().strip(".").lower()
    if name.startswith("*."):
        name = name[2:]
    if not name or name in JUNK or len(name) > 253 or IPV4.match(name):
        return None
    try:
        name.encode("ascii")
    except UnicodeEncodeError:
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    labels = name.split(".")
    if len(labels) < 2 or not all(LABEL.match(l) for l in labels):
        return None
    return name


def parse_line(line: str) -> tuple[str | None, bool]:
    """Return (domain, is_exception) for one input line."""
    line = line.strip()
    if not line or line[0] in "#![":
        return None, False
    if line.startswith("@@||"):
        m = re.match(r"^@@\|\|([^/^$*|]+)\^(\$important)?$", line)
        return (normalize(m.group(1)) if m else None), True
    if line.startswith("||"):
        # Only plain host rules: ||host^  (no path, no $options, no wildcards)
        m = re.match(r"^\|\|([^/^$*|]+)\^$", line)
        return (normalize(m.group(1)) if m else None), False
    if any(c in line for c in "/$|^"):
        return None, False  # other adblock network rules
    if re.search(r"\S#", line):
        # Cosmetic rules ("example.com##.ad", "a.com,b.com#@#.x", "#?#", "#$#")
        # name the sites they apply on, not hosts to block. A hosts-file
        # comment always has whitespace before its '#'.
        return None, False
    line = line.split("#", 1)[0].strip()
    parts = line.split()
    if len(parts) >= 2 and parts[0] in HOSTS_IPS:
        return normalize(parts[1]), False
    if len(parts) == 1:
        return normalize(parts[0]), False
    return None, False


USER_AGENT = "pockethole-blocklist-builder"


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.read()
    except urllib.error.URLError as e:
        # python.org builds on macOS ship without a CA bundle until
        # "Install Certificates.command" is run; curl uses the system store.
        if not isinstance(e.reason, ssl.SSLError) or not shutil.which("curl"):
            raise
        out = subprocess.run(["curl", "-fsSL", "--max-time", "300", "-A", USER_AGENT, url],
                             check=True, capture_output=True)
        return out.stdout


def fetch(url: str) -> str:
    return fetch_bytes(url).decode("utf-8", "replace")


def read_source(src: str) -> str:
    if re.match(r"^https?://", src):
        print(f"  fetching {src}", file=sys.stderr)
        return fetch(src)
    return Path(src).read_text(encoding="utf-8", errors="replace")


def parents(domain: str):
    labels = domain.split(".")
    for i in range(1, len(labels) - 1):
        yield ".".join(labels[i:])


# Never ship an image that blocks these: a single bad source line would take
# down the site and, because blocking covers subdomains, everything under it.
CANARIES = [
    "google.com", "www.google.com", "youtube.com", "googlevideo.com", "gstatic.com",
    "apple.com", "icloud.com", "amazon.com", "microsoft.com", "office.com",
    "facebook.com", "instagram.com", "whatsapp.net", "github.com", "wikipedia.org",
    "reddit.com", "linkedin.com", "netflix.com", "spotify.com", "zoom.us",
    "cloudflare.com", "stackoverflow.com", "columbia.edu",
]


def blocked_by(domains, name: str):
    for d in [name, *parents(name)]:
        if d in domains:
            return d
    return None


def build(sources: list[str], allow_files: list[Path], verbose=True):
    blocked: dict[str, int] = {}   # domain -> index of first source listing it
    exceptions: set[str] = set()
    per_source = []
    for i, src in enumerate(sources):
        text = read_source(src)
        n_new = n_total = 0
        for line in text.splitlines():
            dom, is_exc = parse_line(line)
            if not dom:
                continue
            if is_exc:
                exceptions.add(dom)
                continue
            n_total += 1
            if dom not in blocked:
                blocked[dom] = i
                n_new += 1
        per_source.append((src, n_total, n_new))
    for path in allow_files:
        for line in path.read_text().splitlines():
            dom = normalize(line.split("#", 1)[0])
            if dom:
                exceptions.add(dom)

    # Drop allow-listed names (and anything below them), then entries whose
    # parent domain is already blocked.
    def excepted(d):
        return d in exceptions or any(p in exceptions for p in parents(d))

    kept = {d: s for d, s in blocked.items() if not excepted(d)}
    n_excepted = len(blocked) - len(kept)
    # Parent-blocked entries are only redundant if the parent itself survives.
    pruned = {d: s for d, s in kept.items() if not any(p in kept for p in parents(d))}
    n_redundant = len(kept) - len(pruned)

    stats = dict(per_source=per_source, raw=len(blocked), excepted=n_excepted,
                 redundant=n_redundant, final=len(pruned),
                 kept=kept)  # all blocked names before parent-pruning (ML training)
    return pruned, stats


def write_image(path: Path, hashes: list[int], serial: int):
    payload = b"".join(struct.pack("<Q", h) for h in hashes)
    header = HEADER.pack(MAGIC, VERSION, HEADER.size, len(hashes), int(time.time()),
                         zlib.crc32(payload) & 0xFFFFFFFF, serial)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(header + payload)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", action="append", help="file or URL (repeatable); default: StevenBlack, OISD big, EasyPrivacy, EasyList")
    ap.add_argument("--allow", action="append", type=Path, help=f"allow-list file (repeatable); default: {DEFAULT_ALLOW.relative_to(REPO)}")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--txt", type=Path, help="also write the final domain list here (for review)")
    ap.add_argument("--serial", type=int, default=int(time.strftime("%Y%m%d%H", time.gmtime())),
                    help="update ordering; default: build time as YYYYMMDDHH (UTC)")
    ap.add_argument("--capacity", type=int, default=CAPACITY, help="max hashes (default: fits the partition)")
    ap.add_argument("--truncate", action="store_true", help="drop entries from the last sources instead of failing when over capacity")
    ap.add_argument("--empty", action="store_true", help="write a header-only image")
    args = ap.parse_args(argv)

    if args.empty:
        write_image(args.out, [], args.serial)
        print(f"wrote empty blocklist image to {args.out}")
        return 0

    sources = args.source or DEFAULT_SOURCES
    allow = args.allow if args.allow is not None else ([DEFAULT_ALLOW] if DEFAULT_ALLOW.exists() else [])
    domains, st = build(sources, allow)

    for src, total, new in st["per_source"]:
        print(f"  {total:>8,} entries, {new:>8,} new   {src}")
    print(f"  {st['raw']:>8,} unique, -{st['excepted']:,} allow-listed, "
          f"-{st['redundant']:,} covered by a parent domain -> {st['final']:,}")

    bad = [(c, blocked_by(domains, c)) for c in CANARIES if blocked_by(domains, c)]
    if bad:
        for c, by in bad:
            print(f"error: would block {c} (listed: {by}); add it to an allow-list if intended",
                  file=sys.stderr)
        return 1

    ordered = sorted(domains, key=lambda d: (domains[d], d))  # earlier sources win
    if len(ordered) > args.capacity:
        msg = f"{len(ordered):,} domains exceed capacity of {args.capacity:,}"
        if not args.truncate:
            print(f"error: {msg}; use fewer sources or --truncate", file=sys.stderr)
            return 1
        print(f"warning: {msg}; dropping {len(ordered) - args.capacity:,} from the last sources")
        ordered = ordered[: args.capacity]

    hashes = sorted({fnv1a64(d) for d in ordered})
    if len(hashes) != len(ordered):
        print(f"note: {len(ordered) - len(hashes)} hash collision(s) merged")
    write_image(args.out, hashes, args.serial)
    if args.txt:
        args.txt.parent.mkdir(parents=True, exist_ok=True)
        args.txt.write_text("\n".join(sorted(ordered)) + "\n")
    size = HEADER.size + 8 * len(hashes)
    print(f"wrote {len(hashes):,} hashes ({size / 1024:.0f} KB, {100 * len(hashes) / CAPACITY:.0f}% of partition) to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
