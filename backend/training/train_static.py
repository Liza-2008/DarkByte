"""Step 2: permission model + malware-family reference centroids."""
import json

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression

from app.config import settings
from app.features.code_embeddings import backend_name

from .common import load, metrics, read_index


def main():
    tr, va = read_index("train"), read_index("val")
    Dtr = [load(r) for r in tr]
    Dva = [load(r) for r in va]

    # ---- permission co-occurrence model
    Xtr = np.stack([d["perm"] for d in Dtr]); ytr = np.array([int(d["label"]) for d in Dtr])
    Xva = np.stack([d["perm"] for d in Dva]); yva = np.array([int(d["label"]) for d in Dva])
    clf = LogisticRegression(max_iter=2000, C=1.0, class_weight="balanced").fit(Xtr, ytr)
    joblib.dump(clf, settings.models_dir / "permission_model.joblib")
    print("permission model val:", metrics(yva, clf.predict_proba(Xva)[:, 1]))

    # ---- family centroids (train split only)
    fams = {}
    for d in Dtr:
        fams.setdefault(str(d["family"]), []).append(d["emb"])
    names, cents, is_mal = [], [], []
    for f, embs in sorted(fams.items()):
        if len(embs) < 3:
            continue
        c = np.mean(embs, 0)
        c /= np.linalg.norm(c) or 1
        names.append(f); cents.append(c); is_mal.append(f != "benign")
    tag = "codebert" if backend_name() == "codebert" else "hashing"
    np.savez(settings.models_dir / f"family_refs_{tag}.npz", names=np.array(names), centroids=np.stack(cents),
             is_malware=np.array(is_mal))
    print(f"family refs ({tag}): {len(names)} families")

    # nearest-centroid family accuracy on val malware
    C = np.stack(cents)
    ok = tot = 0
    for d in Dva:
        if int(d["label"]) == 1 and str(d["family"]) in names:
            tot += 1
            ok += names[int(np.argmax(C @ d["emb"]))] == str(d["family"])
    print(f"family top-1 accuracy on val: {ok}/{tot}")
    json.dump({"families": names}, open(settings.models_dir / "families.json", "w"), indent=1)


if __name__ == "__main__":
    main()
