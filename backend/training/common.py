import csv
from pathlib import Path

import numpy as np

BASE = Path(__file__).resolve().parent.parent
RAW = BASE / "data" / "raw"
FEAT = BASE / "data" / "features"
DYN = BASE / "data" / "dynamic"
INDEX = FEAT / "index.csv"


def list_samples():
    """Yield (path, label, family, holdout) for every APK in data/raw."""
    for p in sorted((RAW / "malware").glob("*/*.apk")):
        yield p, 1, p.parent.name, False
    for p in sorted((RAW / "benign").glob("*.apk")):
        yield p, 0, "benign", False
    for lab, name in ((1, "malware"), (0, "benign")):
        for p in sorted((RAW / "holdout" / name).glob("*.apk")):
            yield p, lab, "holdout_" + name, True


def read_index(split: str | None = None) -> list[dict]:
    rows = list(csv.DictReader(open(INDEX)))
    return [r for r in rows if split is None or r["split"] == split]


def load(row) -> dict:
    return dict(np.load(FEAT / f"{row['sha256']}.npz", allow_pickle=True))


def metrics(y, prob, thr=0.5) -> dict:
    from sklearn.metrics import f1_score, recall_score, roc_auc_score
    y, prob = np.asarray(y), np.asarray(prob)
    pred = (prob >= thr).astype(int)
    fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    return {"recall": round(float(recall_score(y, pred)), 4), "fpr": round(fp / max(fp + tn, 1), 4),
            "f1": round(float(f1_score(y, pred)), 4),
            "auc_roc": round(float(roc_auc_score(y, prob)), 4) if len(set(y)) > 1 else None, "n": int(len(y))}
