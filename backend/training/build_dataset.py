"""Step 1: extract static features for every APK in data/raw (parallel).

Stores per APK: permission vector, code embedding, call-graph node features +
edges, and the heuristic static sub-scores. Split is stratified by family
(70/15/15); holdout/ samples always go to 'test'.
"""
import argparse
import csv
import hashlib
import tempfile
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

import numpy as np

from .common import FEAT, INDEX, list_samples


def extract(path: str, label: int, family: str):
    from app.features import cfg_gnn, code_embeddings, permissions, strings_urls
    from app.features.apis import method_id, sensitive_calls
    from app.pipeline.unpack import unpack_apk

    sha = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    out = FEAT / f"{sha}.npz"
    if out.exists():
        return sha, label, family, "cached"
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "artifacts").mkdir()
        info = unpack_apk(path, Path(td), light=True)
        ctx = info.pop("_ctx")
        flagged = {method_id(m) for m in ctx["methods"] if sensitive_calls(m)}
        emb = code_embeddings.apk_embedding(ctx["methods"], flagged)
        G = cfg_gnn.prune(ctx["callgraph"])
        X, E = cfg_gnn.node_features(G)
        st = strings_urls.analyse_strings(ctx)
        np.savez_compressed(
            out, perm=permissions.encode(ctx["permissions"]), emb=emb, X=X, E=E,
            label=label, family=family, package=info["package"],
            perm_score=permissions.analyse_permissions(ctx["permissions"])["score"],
            cfg_score=cfg_gnn.analyse_cfg(ctx)["score"], str_score=st["score"],
            urls=np.array([u["url"] for u in st["urls"]], dtype=object))
    return sha, label, family, "ok"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()
    FEAT.mkdir(parents=True, exist_ok=True)

    samples = list(list_samples())
    print(f"{len(samples)} APKs found")
    rows = []
    with ProcessPoolExecutor(args.workers) as ex:
        futs = {ex.submit(extract, str(p), lab, fam): (p, lab, fam, hold) for p, lab, fam, hold in samples}
        for i, f in enumerate(as_completed(futs), 1):
            p, lab, fam, hold = futs[f]
            try:
                sha, lab, fam, st = f.result()
                rows.append({"sha256": sha, "label": lab, "family": fam, "holdout": hold, "path": str(p)})
            except Exception as e:  # noqa
                print("FAILED", p.name, e)
            if i % 50 == 0:
                print(f"{i}/{len(samples)}")

    # stratified split by family
    rng = np.random.default_rng(42)
    by_fam = defaultdict(list)
    for r in rows:
        (by_fam["__holdout__"] if r["holdout"] else by_fam[r["family"]]).append(r)
    for fam, rs in by_fam.items():
        if fam == "__holdout__":
            for r in rs:
                r["split"] = "test"
            continue
        rng.shuffle(rs)
        n = len(rs)
        for i, r in enumerate(rs):
            r["split"] = "train" if i < 0.7 * n else "val" if i < 0.85 * n else "test"
    with open(INDEX, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["sha256", "label", "family", "split", "holdout", "path"])
        w.writeheader()
        w.writerows(rows)
    print("wrote", INDEX)


if __name__ == "__main__":
    main()
