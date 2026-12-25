"""Step 7: calibrated meta-learner over the 5 risk dimensions + final metrics.

Dimension scores are recomputed for val/test APKs using the CURRENT models,
so run this after the other training steps.
"""
import json
import tempfile
from pathlib import Path

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.linear_model import LogisticRegression

from app.config import settings
from app.features.cfg_gnn import analyse_cfg
from app.features.code_embeddings import analyse_code
from app.features.permissions import analyse_permissions
from app.features.strings_urls import analyse_strings
from app.pipeline.unpack import unpack_apk
from app.scoring.risk import DIMENSIONS, dimension_scores
from app.visual.brand import analyse_brand
from app.dynamic.sequence_model import score_sequence

from .common import DYN, metrics, read_index


def dims_for(row) -> np.ndarray:
    with tempfile.TemporaryDirectory() as td:
        art = Path(td) / "artifacts"; art.mkdir()
        info = unpack_apk(row["path"], Path(td), light=True)
        ctx = info.pop("_ctx")
        R = {"apk": info, "permissions": analyse_permissions(ctx["permissions"]), "code": analyse_code(ctx, Path(td)),
             "cfg": analyse_cfg(ctx), "strings": analyse_strings(ctx)}
        R["visual"] = analyse_brand(info, [], ctx, art)
        dyn_file = DYN / f"{row['sha256']}.json"
        if dyn_file.exists():
            d = json.load(open(dyn_file))
            if d.get("ran"):
                R["dynamic"] = {"ran": True, "sequence": score_sequence(d["events"])}
        D = dimension_scores(R)
    return np.array([D[k]["score"] / 100 for k in DIMENSIONS])


def main():
    va, te = read_index("val"), read_index("test")
    print(f"computing dimensions for {len(va)} val + {len(te)} test APKs ...")
    Xva = np.stack([dims_for(r) for r in va]); yva = np.array([int(r["label"]) for r in va])
    Xte = np.stack([dims_for(r) for r in te]); yte = np.array([int(r["label"]) for r in te])

    lin = LogisticRegression(class_weight="balanced", max_iter=1000).fit(Xva, yva)
    minority = int(min(np.bincount(yva, minlength=2)))
    if minority < 2:
        raise SystemExit("val split needs at least 2 malware and 2 benign APKs — add more data")
    method = "isotonic" if len(yva) >= 200 else "sigmoid"   # isotonic overfits small sets
    cal = CalibratedClassifierCV(LogisticRegression(class_weight="balanced", max_iter=1000),
                                 method=method, cv=min(5, minority)).fit(Xva, yva)
    joblib.dump({"model": cal, "linear": lin, "background": Xva[np.random.default_rng(0).choice(len(Xva), min(100, len(Xva)), replace=False)]},
                settings.models_dir / "meta_learner.joblib")

    w = np.array([0.25, 0.20, 0.20, 0.15, 0.20])
    res = {"meta_learner_test": metrics(yte, cal.predict_proba(Xte)[:, 1]),
           "fixed_weights_test": metrics(yte, Xte @ w, thr=0.5),
           "coefficients": dict(zip(DIMENSIONS, lin.coef_[0].round(3).tolist())),
           "targets": {"recall": ">0.90", "fpr": "<0.05", "f1": ">0.88", "auc_roc": ">0.95"}}
    json.dump(res, open(settings.models_dir / "metrics.json", "w"), indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
