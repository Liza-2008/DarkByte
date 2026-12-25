"""4.1 Permission vectors + co-occurrence scoring.

If models/permission_model.joblib exists (training/train_static.py), its
malware probability is used; otherwise a co-occurrence heuristic.
"""
import itertools

import numpy as np

from ..config import settings
from .knowledge import DANGEROUS_COMBOS, PERMISSION_RISK, PERMISSION_VOCAB

_model = None
_model_loaded = False


def short(p: str) -> str:
    return p.split(".")[-1].upper()


def encode(perms: list[str]) -> np.ndarray:
    """Binary vector over vocab + pairwise co-occurrence of the dangerous combos."""
    s = {short(p) for p in perms}
    vec = [1.0 if v in s else 0.0 for v in PERMISSION_VOCAB[:-1]]
    vec.append(1.0 if any(p not in PERMISSION_VOCAB for p in s) else 0.0)
    vec += [1.0 if a in s and b in s else 0.0 for (a, b), _, _ in DANGEROUS_COMBOS]
    return np.array(vec, dtype=np.float32)


def _load():
    global _model, _model_loaded
    if not _model_loaded:
        p = settings.models_dir / "permission_model.joblib"
        if p.exists():
            import joblib
            _model = joblib.load(p)
        _model_loaded = True
    return _model


def analyse_permissions(perms: list[str]) -> dict:
    s = {short(p) for p in perms}
    combos = [{"permissions": list(pair), "weight": w, "why": why}
              for pair, w, why in DANGEROUS_COMBOS if all(x in s for x in pair)]
    risky = sorted(({"permission": p, "risk": PERMISSION_RISK[p]} for p in s if p in PERMISSION_RISK),
                   key=lambda x: -x["risk"])

    model = _load()
    if model is not None:
        prob = float(model.predict_proba(encode(perms).reshape(1, -1))[0, 1])
        score, method = prob * 100, "trained model (logistic regression)"
    else:
        # noisy-OR over individual risks, then boost with combos
        single = 1 - np.prod([1 - r["risk"] * 0.5 for r in risky]) if risky else 0.0
        combo = 1 - np.prod([1 - c["weight"] * 0.8 for c in combos]) if combos else 0.0
        score = 100 * (1 - (1 - single) * (1 - combo))
        method = "co-occurrence heuristic"

    return {
        "score": round(float(score), 1),
        "method": method,
        "total": len(perms),
        "dangerous": risky,
        "combos": combos,
        "custom": [p for p in perms if short(p) not in PERMISSION_VOCAB],
    }
