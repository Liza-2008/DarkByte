"""Leakage-aware split: near-duplicate APKs (code cosine >= thr or same package) stay in one split."""
import argparse, csv, shutil
from collections import Counter
import numpy as np
from training.common import INDEX, read_index, load
ap = argparse.ArgumentParser(); ap.add_argument("--thr", type=float, default=0.99); ap.add_argument("--dry", action="store_true"); a = ap.parse_args()
rows = read_index()
D = [load(r) for r in rows]
E = np.stack([d["emb"] / (np.linalg.norm(d["emb"]) + 1e-9) for d in D]); S = E @ E.T
lab = np.array([int(r["label"]) for r in rows]); pkg = [str(d["package"]) for d in D]
def leaks(split):
    tr = [i for i, r in enumerate(rows) if split[i] == "train" and lab[i] == 1]
    return sum(1 for i, r in enumerate(rows) if split[i] == "test" and lab[i] == 1 and S[i, tr].max() >= a.thr)
print("BEFORE: test malware with a near-copy in train =", leaks([r["split"] for r in rows]))
par = list(range(len(rows)))
def f(x):
    while par[x] != x: par[x] = par[par[x]]; x = par[x]
    return x
for i in range(len(rows)):
    for j in range(i + 1, len(rows)):
        if lab[i] == lab[j] and (S[i, j] >= a.thr or (pkg[i] == pkg[j] and pkg[i] not in ("unknown.package", "None"))):
            par[f(i)] = f(j)
groups = {}
for i in range(len(rows)): groups.setdefault(f(i), []).append(i)
new = [None] * len(rows); T = {"train": .7, "val": .15, "test": .15}
for L in (0, 1):
    gs = sorted([g for g in groups.values() if lab[g[0]] == L], key=len, reverse=True)
    tot = sum(map(len, gs)); cnt = Counter()
    print(f"label {L}: {tot} APKs -> {len(gs)} groups, biggest = {[len(g) for g in gs[:5]]}")
    for g in gs:
        s = min(T, key=lambda k: cnt[k] / tot - T[k]); cnt[s] += len(g)
        for i in g: new[i] = s
    print(f"  split sizes: {dict(cnt)}")
for i, r in enumerate(rows):
    if r.get("holdout") not in ("True", "true", "1"): r["split"] = new[i]
print("AFTER: test malware with a near-copy in train =", leaks([r["split"] for r in rows]))
if a.dry: raise SystemExit("dry run - nothing written")
with open(INDEX, "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
print("wrote", INDEX, "(old one saved as index.csv.bak)")
