"""Stage 7 — risk score (Section 7 of the design).

Default: fixed weighted ensemble from the design doc.
If models/meta_learner.joblib exists (training/train_meta.py), a calibrated
logistic-regression meta-learner replaces the fixed weights and attributions
are SHAP values (exact for a linear model).
"""
import numpy as np

from ..config import settings
from ..features.strings_urls import classify_url

DIMENSIONS = ["Code Behavior", "Permission Abuse", "Network Activity", "Static Indicators", "Brand / UI Impersonation"]
WEIGHTS = {"Code Behavior": 0.25, "Permission Abuse": 0.20, "Network Activity": 0.20,
           "Static Indicators": 0.15, "Brand / UI Impersonation": 0.20}


def severity(score: float) -> str:
    return "Low" if score <= 30 else "Medium" if score <= 60 else "High" if score <= 80 else "Critical"


def _g(R, *path, default=0.0):
    cur = R
    for p in path:
        if not isinstance(cur, dict) or p not in cur or cur[p] is None:
            return default
        cur = cur[p]
    return cur


def dimension_scores(R: dict) -> dict:
    # --- code behaviour: embeddings + GNN + LLM + runtime sequence
    parts = {"embedding": _g(R, "code", "score", default=None), "gnn": _g(R, "cfg", "score", default=None),
             "llm": _g(R, "genai", "llm_code_score", default=None),
             "runtime_sequence": _g(R, "dynamic", "sequence", "score", default=None)}
    vals = [v for v in parts.values() if v is not None]
    code = 0.6 * np.mean(vals) + 0.4 * max(vals) if vals else 0.0

    # --- network: static URLs + sandbox traffic
    st = R.get("strings") or {}
    dyn = R.get("dynamic") or {}
    worst_static = max((u["malicious_prob"] for u in st.get("urls", [])), default=0.0)
    dyn_urls = dyn.get("contacted_urls", []) + [f"http://{d}/" for d in dyn.get("contacted_domains", [])]
    worst_dyn = max((classify_url(u) for u in dyn_urls), default=0.0)
    net = 100 * max(worst_static * 0.8, worst_dyn)
    if st.get("telegram_bots"):
        net = max(net, 85)
    if dyn.get("otp_possibly_exfiltrated"):
        net = max(net, 95)
    if _g(dyn, "category_counts", "ssl_bypass", default=0):
        net = min(100, net + 10)

    return {
        "Code Behavior": {"score": round(float(code), 1), "parts": parts},
        "Permission Abuse": {"score": _g(R, "permissions", "score")},
        "Network Activity": {"score": round(float(net), 1), "parts": {"static_url_max": worst_static, "sandbox_url_max": worst_dyn}},
        "Static Indicators": {"score": _g(R, "strings", "score")},
        "Brand / UI Impersonation": {"score": _g(R, "visual", "score")},
    }


def _meta():
    p = settings.models_dir / "meta_learner.joblib"
    if p.exists():
        import joblib
        return joblib.load(p)   # {"model": CalibratedClassifierCV, "linear": LogisticRegression, "background": ndarray}
    return None


def compute_risk(R: dict) -> dict:
    dims = dimension_scores(R)
    x = np.array([dims[d]["score"] / 100 for d in DIMENSIONS])
    meta = _meta()

    if meta:
        prob = float(meta["model"].predict_proba(x.reshape(1, -1))[0, 1])
        score = prob * 100
        lin = meta["linear"]
        try:
            import shap
            expl = shap.LinearExplainer(lin, meta["background"])
            phi = np.array(expl.shap_values(x.reshape(1, -1))).reshape(-1)
        except Exception:  # noqa
            phi = lin.coef_[0] * (x - meta["background"].mean(0))
        method = "calibrated meta-learner (logistic regression) + SHAP"
        weights = {d: round(float(w), 3) for d, w in zip(DIMENSIONS, lin.coef_[0])}
        contrib = {d: float(p) for d, p in zip(DIMENSIONS, phi)}
    else:
        score = float(sum(WEIGHTS[d] * dims[d]["score"] for d in DIMENSIONS))
        method = "weighted ensemble (design weights)"
        weights = WEIGHTS
        contrib = {d: WEIGHTS[d] * dims[d]["score"] for d in DIMENSIONS}

    # deterministic escalation rules (auditable, listed in report)
    rules = []
    if (R.get("dynamic") or {}).get("otp_possibly_exfiltrated"):
        rules.append("OTP SMS was read and then data left the device -> minimum Critical")
        score = max(score, 85)
    if any(c.get("repackaged") for c in (R.get("visual") or {}).get("candidates", [])[:1]):
        rules.append("Repackaged clone of a genuine bank app (same package, different certificate) -> minimum Critical")
        score = max(score, 90)
    if (R.get("strings") or {}).get("telegram_bots") and (R.get("permissions") or {}).get("combos"):
        rules.append("Telegram bot C2 + dangerous permission combination -> minimum High")
        score = max(score, 70)

    pos = {d: max(v, 0) for d, v in contrib.items()}
    total = sum(pos.values()) or 1
    attribution = sorted(({"dimension": d, "contribution": round(contrib[d], 3),
                           "percent": round(100 * pos[d] / total, 1)} for d in DIMENSIONS),
                         key=lambda a: -a["contribution"])
    for d in DIMENSIONS:
        dims[d]["weight"] = weights[d]
        dims[d]["contribution"] = round(contrib[d], 3)

    score = round(min(max(score, 0), 100), 1)
    return {"score": score, "severity": severity(score), "method": method, "dimensions": dims,
            "attribution": attribution, "rules_applied": rules}
