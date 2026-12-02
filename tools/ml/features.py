"""Domain feature extraction, version 1.

Must match firmware/components/pocketcore/src/mlfeat.c exactly; see the spec
in mlfeat.h. tests/host checks both sides against shared vectors
(`python3 tools/ml/features.py --vectors ...`).
"""

from __future__ import annotations

import math

import numpy as np

VERSION = 1
NUMERIC = 8
NGRAM_MIN, NGRAM_MAX = 3, 5


def fnv1a32(tag: int, s: bytes) -> int:
    h = 2166136261
    h ^= tag
    h = (h * 16777619) & 0xFFFFFFFF
    for b in s:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def width(buckets: int) -> int:
    return buckets + NUMERIC


def hashed_slots(name: str, buckets: int) -> set[int]:
    raw = name.encode("ascii")[:253]
    slots = set()
    padded = b"^" + raw + b"$"
    for n in range(NGRAM_MIN, NGRAM_MAX + 1):
        for i in range(len(padded) - n + 1):
            slots.add(fnv1a32(n, padded[i:i + n]) % buckets)
    labels = [l for l in raw.split(b".") if l]
    for l in labels:
        slots.add(fnv1a32(ord("L"), l) % buckets)
    if len(labels) >= 3:
        slots.add(fnv1a32(ord("F"), labels[0]) % buckets)
    return slots


def numeric(name: str) -> list[float]:
    raw = name.encode("ascii")[:253]
    n = len(raw)
    labels = [l for l in raw.split(b".") if l]
    digits = sum(48 <= c <= 57 for c in raw)
    hyphens = raw.count(b"-")
    letters = vowels = run = max_run = 0
    for c in raw:
        if 97 <= c <= 122:
            letters += 1
            if c in b"aeiou":
                vowels += 1
                run = 0
            else:
                run += 1
                max_run = max(max_run, run)
        else:
            run = 0
    entropy = 0.0
    for c in set(raw):
        p = raw.count(c) / n
        entropy -= p * math.log2(p)
    longest = max((len(l) for l in labels), default=0)
    f32 = np.float32
    return [
        min(f32(n) / f32(64), f32(2)),
        min(f32(len(labels)) / f32(8), f32(2)),
        f32(digits) / f32(n) if n else f32(0),
        min(f32(hyphens) / f32(4), f32(2)),
        f32(entropy / 5.0),
        min(f32(longest) / f32(32), f32(2)),
        f32(vowels) / f32(letters) if letters else f32(0),
        min(f32(max_run) / f32(8), f32(2)),
    ]


def extract(name: str, buckets: int) -> np.ndarray:
    v = np.zeros(width(buckets), dtype=np.float32)
    v[list(hashed_slots(name, buckets))] = 1.0
    v[buckets:] = numeric(name)
    return v


def write_vectors(path: str, names: list[str], buckets: int) -> None:
    """One line per name: name, sorted hashed slots, numeric values."""
    with open(path, "w") as f:
        f.write(f"# mlfeat v{VERSION} test vectors, buckets={buckets}\n")
        for name in names:
            slots = " ".join(str(s) for s in sorted(hashed_slots(name, buckets)))
            nums = " ".join(f"{x:.6f}" for x in numeric(name))
            f.write(f"{name}|{slots}|{nums}\n")


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--vectors", required=True, help="write C cross-check vectors here")
    ap.add_argument("--buckets", type=int, default=2048)
    a = ap.parse_args()
    write_vectors(a.vectors, [
        "ads.doubleclick.net", "en.wikipedia.org", "x7k2q9zp.example-adtech.com",
        "a.b", "metrics.app-measurement.com", "pixel-tracker-01.cdn-analytics.io",
        "www.google.com", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com",
        "bcdfghjklm.xyz", "1234567890.net", "ok.metrics.example.io",
    ], a.buckets)
