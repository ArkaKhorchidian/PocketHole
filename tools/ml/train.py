#!/usr/bin/env python3
"""Train PocketHole's on-device domain classifier and write the model image.

Positives: every name on the public blocklists (tools/build_blocklist.py
sources, before parent-pruning). Negatives: the Cisco Umbrella top 1M (real
DNS query names, subdomains included) and Tranco top 1M (popular sites),
minus anything a blocklist covers.

The data is split by registrable domain (example.com), so the test set only
has names from sites the model never saw: the closest offline stand-in for
"a new ad domain that isn't on any list yet".

The decision threshold is stored as a logit (pre-sigmoid score).

Model: hashed character n-grams + label tokens + 8 numeric features
(features.py, mirrored in firmware mlfeat.c) -> Dense(32, ReLU) -> Dense(1,
sigmoid), quantized to int8 for TensorFlow Lite Micro. Trained as an
embedding bag (sparse) and exported as the equivalent dense layer.

Usage (from the repo root, with the venv from tools/ml/README):
  tools/ml/.venv/bin/python tools/ml/train.py
  tools/ml/.venv/bin/python tools/ml/train.py --umbrella top-1m.csv.zip --tranco tranco.zip
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import random
import struct
import sys
import time
import urllib.request
import zipfile
import zlib
from multiprocessing import Pool
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "tools"))

import build_blocklist as bb  # noqa: E402
import features  # noqa: E402

UMBRELLA_URL = "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
DEFAULT_OUT = REPO / "firmware" / "model" / "model.bin"

# Second-level labels under which registrations happen (co.uk, com.au, ...).
SLD = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "nic", "mil"}

MAGIC = b"PHML"
HEADER = struct.Struct("<4sHHIIIIffIIffII8x")  # 64 bytes, see firmware mlfile.h
assert HEADER.size == 64


# ---------------------------------------------------------------- data

def registrable(name: str) -> str:
    labels = name.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SLD:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def split_of(name: str) -> int:
    """0 = train, 1 = validation, 2 = test (80/10/10 by registrable domain)."""
    h = int(hashlib.md5(registrable(name).encode()).hexdigest()[:8], 16) % 10
    return 0 if h < 8 else (1 if h == 8 else 2)


def read_ranked_zip(src: str) -> list[str]:
    if src.startswith("http"):
        print(f"  fetching {src}", file=sys.stderr)
        data = bb.fetch_bytes(src)
    else:
        data = Path(src).read_bytes()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        text = z.read(z.namelist()[0]).decode("utf-8", "replace")
    out = []
    for line in text.splitlines():
        _, _, name = line.partition(",")
        name = bb.normalize(name)
        if name:
            out.append(name)
    return out


def blocked(kept: set[str], name: str) -> bool:
    return name in kept or any(p in kept for p in bb.parents(name))


# ---------------------------------------------------------------- features

def _slots(args):
    name, buckets = args
    return np.fromiter(sorted(features.hashed_slots(name, buckets)), dtype=np.int32), \
        np.asarray(features.numeric(name), dtype=np.float32)


def featurize(names: list[str], buckets: int):
    """CSR representation: indptr, indices, numeric matrix."""
    with Pool() as pool:
        rows = pool.map(_slots, [(n, buckets) for n in names], chunksize=4096)
    lengths = np.fromiter((len(r[0]) for r in rows), dtype=np.int64, count=len(rows))
    indptr = np.zeros(len(rows) + 1, dtype=np.int64)
    np.cumsum(lengths, out=indptr[1:])
    indices = np.concatenate([r[0] for r in rows]) if rows else np.zeros(0, np.int32)
    numeric = np.stack([r[1] for r in rows]) if rows else np.zeros((0, features.NUMERIC), np.float32)
    return indptr, indices, numeric


def dense_rows(csr, rows, buckets):
    indptr, indices, numeric = csr
    x = np.zeros((len(rows), features.width(buckets)), dtype=np.float32)
    for i, r in enumerate(rows):
        x[i, indices[indptr[r]:indptr[r + 1]]] = 1.0
    x[:, buckets:] = numeric[rows]
    return x


# ---------------------------------------------------------------- model

def train(csr, y, train_rows, val_rows, buckets, hidden, epochs, batch, lr, seed, max_fpr):
    import tensorflow as tf

    tf.random.set_seed(seed)
    indptr, indices, numeric = csr
    init = tf.keras.initializers.GlorotUniform(seed=seed)
    W1 = tf.Variable(init((buckets, hidden)), name="W1")
    U = tf.Variable(init((features.NUMERIC, hidden)), name="U")
    b1 = tf.Variable(tf.zeros(hidden), name="b1")
    W2 = tf.Variable(init((hidden, 1)), name="W2")
    b2 = tf.Variable(tf.zeros(1), name="b2")
    params = [W1, U, b1, W2, b2]
    steps = epochs * ((len(train_rows) + batch - 1) // batch)
    opt = tf.keras.optimizers.Adam(tf.keras.optimizers.schedules.CosineDecay(lr, steps, alpha=0.05))

    pos = y[train_rows].sum()
    neg = len(train_rows) - pos
    pos_weight = float(neg / max(pos, 1))

    @tf.function(reduce_retracing=True)
    def step(vals, seg, num, labels, n):
        with tf.GradientTape() as tape:
            h = tf.math.unsorted_segment_sum(tf.gather(W1, vals), seg, n)
            h = tf.nn.relu(h + num @ U + b1)
            h = tf.nn.dropout(h, rate=0.3, seed=seed)
            logits = tf.squeeze(h @ W2 + b2, -1)
            loss = tf.reduce_mean(tf.nn.weighted_cross_entropy_with_logits(labels, logits, pos_weight))
            loss += 2e-5 * (tf.reduce_sum(tf.square(W1)) + tf.reduce_sum(tf.square(W2)))
        opt.apply_gradients(zip(tape.gradient(loss, params), params))
        return loss

    rng = np.random.default_rng(seed)
    best = None  # (validation recall at the operating point, weights)
    for epoch in range(epochs):
        order = rng.permutation(train_rows)
        losses = []
        t0 = time.time()
        for s in range(0, len(order), batch):
            rows = order[s:s + batch]
            starts, ends = indptr[rows], indptr[rows + 1]
            vals = np.concatenate([indices[a:b] for a, b in zip(starts, ends)])
            seg = np.repeat(np.arange(len(rows), dtype=np.int32), (ends - starts).astype(np.int64))
            losses.append(float(step(vals, seg, numeric[rows], y[rows].astype(np.float32),
                                     np.int32(len(rows)))))
        w = {p.name.split(":")[0]: p.numpy() for p in params}
        s_val = logits_float(w, csr, val_rows, buckets)
        t = pick_threshold(s_val, y[val_rows], max_fpr)
        rec = at_threshold(s_val, y[val_rows], t)["recall"]
        mark = ""
        if best is None or rec > best[0]:
            best, mark = (rec, w), "  *"
        print(f"  epoch {epoch + 1}/{epochs}: loss {np.mean(losses):.4f}, val AUC "
              f"{auc(s_val, y[val_rows]):.4f}, val recall @{max_fpr:.1%} FPR {rec:.1%} "
              f"({time.time() - t0:.0f}s){mark}")
    return best[1]


def logits_float(w, csr, rows, buckets):
    indptr, indices, numeric = csr
    out = np.empty(len(rows), dtype=np.float32)
    for s in range(0, len(rows), 8192):
        r = rows[s:s + 8192]
        h = np.zeros((len(r), w["W1"].shape[1]), dtype=np.float32)
        for i, row in enumerate(r):
            h[i] = w["W1"][indices[indptr[row]:indptr[row + 1]]].sum(0)
        h = np.maximum(h + numeric[r] @ w["U"] + w["b1"], 0)
        out[s:s + 8192] = (h @ w["W2"] + w["b2"])[:, 0]
    return out


def export_tflite(w, rep_x, buckets):
    import tensorflow as tf

    kernel = np.concatenate([w["W1"], w["U"]], axis=0)  # dense equivalent of the bag
    d1 = tf.constant(kernel)
    b1 = tf.constant(w["b1"])
    d2 = tf.constant(w["W2"])
    b2 = tf.constant(w["b2"])

    # Output the logit, not the probability: an int8 sigmoid output only has
    # 1/256 resolution, which can't express thresholds like 0.996. The device
    # applies the sigmoid after dequantizing.
    @tf.function(input_signature=[tf.TensorSpec([1, features.width(buckets)], tf.float32)])
    def model(x):
        h = tf.nn.relu(tf.matmul(x, d1) + b1)
        return tf.matmul(h, d2) + b2

    conv = tf.lite.TFLiteConverter.from_concrete_functions([model.get_concrete_function()], model)
    conv.optimizations = [tf.lite.Optimize.DEFAULT]
    conv.representative_dataset = lambda: ([x[None, :]] for x in rep_x)
    conv.target_spec.supported_ops = [tf.lite.OpsSet.TFLITE_BUILTINS_INT8]
    conv.inference_input_type = tf.int8
    conv.inference_output_type = tf.int8
    return conv.convert()


def score_tflite(blob, x):
    import tensorflow as tf

    it = tf.lite.Interpreter(model_content=blob)
    it.allocate_tensors()
    inp, out = it.get_input_details()[0], it.get_output_details()[0]
    s_in, z_in = inp["quantization"]
    s_out, z_out = out["quantization"]
    res = np.empty(len(x), dtype=np.float32)
    for i, v in enumerate(x):
        q = np.clip(np.round(v / s_in + z_in), -128, 127).astype(np.int8)[None, :]
        it.set_tensor(inp["index"], q)
        it.invoke()
        res[i] = (int(it.get_tensor(out["index"])[0, 0]) - z_out) * s_out
    return res  # logits; the device applies the sigmoid only for display


# ---------------------------------------------------------------- metrics

def auc(scores, labels):
    order = np.argsort(scores)
    ranks = np.empty(len(scores))
    ranks[order] = np.arange(1, len(scores) + 1)
    pos = labels.astype(bool)
    n_pos, n_neg = pos.sum(), (~pos).sum()
    return float((ranks[pos].sum() - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg))


def at_threshold(scores, labels, t):
    pred = scores >= t
    pos = labels.astype(bool)
    tp, fp = int((pred & pos).sum()), int((pred & ~pos).sum())
    return dict(recall=tp / max(pos.sum(), 1), fpr=fp / max((~pos).sum(), 1),
                precision=tp / max(tp + fp, 1))


def pick_threshold(scores, labels, max_fpr):
    neg = np.sort(scores[labels == 0])
    k = int(np.floor(max_fpr * len(neg)))
    return float(neg[len(neg) - k - 1]) + 1e-6 if k < len(neg) else 0.0


# ---------------------------------------------------------------- main

def write_image(path: Path, blob: bytes, buckets: int, t_flag: float, t_block: float,
                serial: int, m: dict, guard: list[int]):
    pad = b"\0" * (-len(blob) % 8)  # guard hashes are 8-byte aligned
    guard_off = HEADER.size + len(blob) + len(pad)
    guard_bytes = b"".join(struct.pack("<Q", h) for h in guard)
    payload = blob + pad + guard_bytes
    header = HEADER.pack(MAGIC, 1, HEADER.size, features.VERSION, buckets, len(blob),
                         zlib.crc32(payload) & 0xFFFFFFFF, t_flag, t_block, int(time.time()),
                         serial, m["recall"], m["fpr"], guard_off, len(guard))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(header + payload)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", action="append", help="blocklist source (default: build_blocklist defaults)")
    ap.add_argument("--umbrella", default=UMBRELLA_URL, help="Umbrella top-1m zip (path or URL)")
    ap.add_argument("--tranco", default=TRANCO_URL, help="Tranco top-1m zip (path or URL)")
    ap.add_argument("--buckets", type=int, default=4096)
    ap.add_argument("--hidden", type=int, default=64)
    ap.add_argument("--epochs", type=int, default=10)
    ap.add_argument("--max-fpr", type=float, default=0.001, help="flag threshold: validation clean-name FPR")
    ap.add_argument("--block-fpr", type=float, default=0.0001, help="block threshold: validation clean-name FPR")
    ap.add_argument("--guard", type=int, default=50000, help="never score names under the top-N Tranco sites")
    ap.add_argument("--negatives", type=int, default=1_000_000, help="cap on clean names used")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--serial", type=int, default=int(time.strftime("%Y%m%d%H", time.gmtime())),
                    help="update ordering; default: build time as YYYYMMDDHH (UTC)")
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    random.seed(a.seed)
    out_dir = HERE / "out"
    out_dir.mkdir(exist_ok=True)

    print("loading blocklists")
    _, st = bb.build(a.source or bb.DEFAULT_SOURCES, [bb.DEFAULT_ALLOW])
    kept: set[str] = set(st["kept"])
    print("loading popular names")
    umbrella = read_ranked_zip(a.umbrella)
    tranco = read_ranked_zip(a.tranco)
    clean = list(dict.fromkeys(n for n in umbrella + tranco if not blocked(kept, n)))
    top10k = [n for n in tranco[:10000] if not blocked(kept, n)]
    # Popular-site guard: names under these registrable domains are never
    # scored on the device (and so are left out of threshold choice/metrics).
    guard = {n for n in tranco[: a.guard] if not blocked(kept, n)}
    guarded = lambda n: n in guard or any(p in guard for p in bb.parents(n))
    random.shuffle(clean)
    clean = clean[: a.negatives]
    ads = sorted(kept)
    names = ads + clean
    y = np.concatenate([np.ones(len(ads), np.int8), np.zeros(len(clean), np.int8)])
    split = np.fromiter((split_of(n) for n in names), dtype=np.int8, count=len(names))
    print(f"  {len(ads):,} ad/tracker names, {len(clean):,} clean names; "
          f"train/val/test {np.bincount(split).tolist()}")

    print(f"featurizing ({a.buckets} buckets)")
    t0 = time.time()
    csr = featurize(names, a.buckets)
    print(f"  {time.time() - t0:.0f}s, {len(csr[1]) / len(names):.0f} active slots per name")

    print("training")
    scored = np.fromiter((not guarded(n) for n in names), dtype=bool, count=len(names))
    tr = np.flatnonzero(split == 0)
    va = np.flatnonzero((split == 1) & scored)  # only names the device would score
    te = np.flatnonzero((split == 2) & scored)
    print(f"  guard: {len(guard):,} popular sites; {1 - scored[y == 0].mean():.0%} of clean names "
          f"are under one and never scored")
    w = train(csr, y, tr, va, a.buckets, a.hidden, a.epochs, 1024, 4e-3, a.seed, a.max_fpr)

    s_va = logits_float(w, csr, va, a.buckets)
    threshold = pick_threshold(s_va, y[va], a.max_fpr)
    t_block = max(pick_threshold(s_va, y[va], a.block_fpr), threshold)
    s_te = logits_float(w, csr, te, a.buckets)
    m_float = dict(auc=auc(s_te, y[te]), **at_threshold(s_te, y[te], threshold))
    m_block = at_threshold(s_te, y[te], t_block)

    print("quantizing")
    rep = dense_rows(csr, np.random.default_rng(a.seed).choice(tr, 500, replace=False), a.buckets)
    blob = export_tflite(w, rep, a.buckets)
    sample = np.random.default_rng(a.seed + 1).choice(te, min(20000, len(te)), replace=False)
    s_q = score_tflite(blob, dense_rows(csr, sample, a.buckets))
    m_int8 = dict(auc=auc(s_q, y[sample]), **at_threshold(s_q, y[sample], threshold))
    top_csr = featurize(top10k, a.buckets)
    s_top = logits_float(w, top_csr, np.arange(len(top10k)), a.buckets)
    top_flagged = [top10k[i] for i in np.flatnonzero(s_top >= threshold) if not guarded(top10k[i])]
    top_flagged_unguarded = [top10k[i] for i in np.flatnonzero(s_top >= threshold)]

    metrics = dict(
        threshold=threshold, buckets=a.buckets, hidden=a.hidden, model_bytes=len(blob),
        block_threshold=t_block, guard_sites=len(guard),
        test_float=m_float, test_float_block=m_block, test_int8_sample=m_int8,
        top10k_flagged=len(top_flagged), top10k_flagged_without_guard=top_flagged_unguarded[:25],
        train_size=int(len(tr)), positives=len(ads), negatives=len(clean),
    )
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2))
    a.out.parent.mkdir(parents=True, exist_ok=True)
    (a.out.parent / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
    (out_dir / "model.tflite").write_bytes(blob)
    guard_hashes = sorted({bb.fnv1a64(n) for n in guard})
    write_image(a.out, blob, a.buckets, threshold, t_block, a.serial, m_float, guard_hashes)

    print(f"\nthreshold logit {threshold:.3f} = p {1 / (1 + np.exp(-threshold)):.4f} "
          f"(validation clean-name FPR <= {a.max_fpr:.2%})")
    m1 = at_threshold(s_te, y[te], pick_threshold(s_va, y[va], 0.01))
    print(f"for reference, at 1% FPR: test recall {m1['recall']:.1%}")
    print(f"test, unseen sites, float: AUC {m_float['auc']:.4f}, recall {m_float['recall']:.1%}, "
          f"FPR {m_float['fpr']:.3%}, precision {m_float['precision']:.1%}")
    print(f"test, int8 model (20k sample): AUC {m_int8['auc']:.4f}, recall {m_int8['recall']:.1%}, "
          f"FPR {m_int8['fpr']:.3%}")
    print(f"block threshold logit {t_block:.3f}: test recall {m_block['recall']:.1%}, "
          f"FPR {m_block['fpr']:.3%}, precision {m_block['precision']:.1%}")
    print(f"Tranco top-10k sites flagged: {len(top_flagged)} with guard "
          f"({len(top_flagged_unguarded)} without: {top_flagged_unguarded[:6]})")
    print(f"wrote {len(blob) / 1024:.0f} KB model + {len(guard_hashes) * 8 / 1024:.0f} KB guard "
          f"to {a.out}")


if __name__ == "__main__":
    main()
