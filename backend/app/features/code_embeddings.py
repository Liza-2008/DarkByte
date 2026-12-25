"""4.2 Code embeddings from smali.

Backends
  hashing  : opcode 1-3gram HashingVectorizer (CPU, no downloads) — default
  codebert : microsoft/codebert-base mean-pooled embeddings (needs torch+transformers)

Reference families are built by training/build_family_refs.py into
models/family_refs_<backend>.npz  (names[], centroids[n,d], is_malware[]).
"""
import hashlib
from collections import Counter
from pathlib import Path

import numpy as np

from ..config import settings
from .apis import java_class_name, method_id, opcodes, sensitive_calls, smali_text

HASH_DIM = 4096
_codebert = None


def backend_name() -> str:
    if settings.embedding_backend == "codebert":
        try:
            import torch  # noqa
            import transformers  # noqa
            return "codebert"
        except ImportError:
            return "hashing (codebert requested but torch/transformers missing)"
    return "hashing"


# ------------------------------------------------------------------ encoders
def _hash_vec(ops: list[str]) -> np.ndarray:
    v = np.zeros(HASH_DIM, dtype=np.float32)
    for n in (1, 2, 3):
        for i in range(len(ops) - n + 1):
            g = " ".join(ops[i:i + n])
            h = int(hashlib.md5(g.encode()).hexdigest()[:8], 16)
            v[h % HASH_DIM] += 1.0 if (h >> 31) & 1 else -1.0
    nrm = np.linalg.norm(v)
    return v / nrm if nrm else v


def _codebert_vecs(texts: list[str]) -> np.ndarray:
    global _codebert
    import torch
    from transformers import AutoModel, AutoTokenizer
    if _codebert is None:
        tok = AutoTokenizer.from_pretrained("microsoft/codebert-base")
        mdl = AutoModel.from_pretrained("microsoft/codebert-base").eval()
        dev = "cuda" if torch.cuda.is_available() else "cpu"
        _codebert = (tok, mdl.to(dev), dev)
    tok, mdl, dev = _codebert
    out = []
    with torch.no_grad():
        for i in range(0, len(texts), 16):
            batch = tok(texts[i:i + 16], padding=True, truncation=True, max_length=512, return_tensors="pt").to(dev)
            h = mdl(**batch).last_hidden_state
            mask = batch["attention_mask"].unsqueeze(-1)
            emb = (h * mask).sum(1) / mask.sum(1)
            out.append(torch.nn.functional.normalize(emb, dim=-1).cpu().numpy())
    return np.vstack(out) if out else np.zeros((0, 768), dtype=np.float32)


def apk_embedding(methods, flagged_ids: set | None = None) -> np.ndarray:
    """APK-level vector = mean of method vectors (sensitive methods weighted x3)."""
    be = backend_name()
    flagged_ids = flagged_ids or set()
    if be == "codebert":
        chosen = [m for m in methods if method_id(m) in flagged_ids][:96]
        chosen += [m for m in methods if method_id(m) not in flagged_ids][: 160 - len(chosen)]
        texts = [smali_text(m, 200) for m in chosen]
        texts = [t for t in texts if t]
        if not texts:
            return np.zeros(768, dtype=np.float32)
        V = _codebert_vecs(texts)
        v = V.mean(0)
    else:
        acc = np.zeros(HASH_DIM, dtype=np.float32)
        for m in methods[:6000]:
            ops = opcodes(m, 600)
            if len(ops) < 3:
                continue
            acc += _hash_vec(ops) * (3.0 if method_id(m) in flagged_ids else 1.0)
        v = acc
    n = np.linalg.norm(v)
    return v / n if n else v


def simhash64(methods) -> str:
    """Code fingerprint for fraud-network correlation (same builder -> same hash)."""
    feats = Counter()
    for m in methods[:6000]:
        ops = opcodes(m, 300)
        for i in range(len(ops) - 2):
            feats[" ".join(ops[i:i + 3])] += 1
    v = [0] * 64
    for f, w in feats.items():
        h = int(hashlib.sha1(f.encode()).hexdigest()[:16], 16)
        for b in range(64):
            v[b] += w if (h >> b) & 1 else -w
    return f"{sum(1 << b for b in range(64) if v[b] > 0):016x}"


# ------------------------------------------------------------------ refs
def _load_refs():
    tag = "codebert" if backend_name() == "codebert" else "hashing"
    p = settings.models_dir / f"family_refs_{tag}.npz"
    if not p.exists():
        return None
    d = np.load(p, allow_pickle=True)
    return list(d["names"]), d["centroids"], list(d["is_malware"])


# ------------------------------------------------------------------ jadx viewer
def _java_snippet(jadx_dir: Path, cls: str, api_names: list[str]) -> dict | None:
    if not jadx_dir or not jadx_dir.exists():
        return None
    outer = java_class_name(cls).split("$")[0]
    f = jadx_dir / "sources" / (outer.replace(".", "/") + ".java")
    if not f.exists():
        return None
    lines = f.read_text(errors="replace").splitlines()
    hits = [i for i, l in enumerate(lines) if any(n in l for n in api_names)]
    if not hits:
        start, end = 0, min(len(lines), 60)
    else:
        start, end = max(0, hits[0] - 15), min(len(lines), hits[-1] + 15)
        if end - start > 120:
            end = start + 120
    return {"file": str(f.relative_to(jadx_dir)), "start_line": start + 1,
            "code": "\n".join(lines[start:end]), "highlight": [h + 1 for h in hits if start <= h < end]}


# ------------------------------------------------------------------ main
def analyse_code(ctx: dict, job_dir: Path) -> dict:
    methods = ctx["methods"]
    flagged = []
    cat_weight = Counter()
    for m in methods:
        calls = sensitive_calls(m)
        if calls:
            w = sum(c["weight"] for c in calls)
            flagged.append((w, m, calls))
            for c in calls:
                cat_weight[c["category"]] = max(cat_weight[c["category"]], c["weight"])
    # most dangerous single API first, then total weight
    flagged.sort(key=lambda x: (-max(c["weight"] for c in x[2]), -x[0]))
    flagged_ids = {method_id(m) for _, m, _ in flagged[:200]}

    emb = apk_embedding(methods, flagged_ids)
    np.save(job_dir / "embedding.npy", emb)

    family = None
    refs = _load_refs()
    if refs is not None and emb.any():
        names, C, is_mal = refs
        sims = C @ emb
        order = np.argsort(-sims)
        ranking = [{"family": names[i], "similarity": round(float(sims[i]) * 100, 1),
                    "malware": bool(is_mal[i])} for i in order[:5]]
        best_mal = max((r for r in ranking if r["malware"]), key=lambda r: r["similarity"], default=None)
        best_ben = max((float(sims[i]) for i in range(len(names)) if not is_mal[i]), default=0.0)
        family = {"nearest": best_mal, "ranking": ranking}
        margin = (best_mal["similarity"] / 100 if best_mal else 0) - best_ben
        if best_ben and margin <= 0:
            family["nearest"] = None
            family["note"] = "closer to safe apps than to any known malware family"
        score = 100 / (1 + np.exp(-12 * margin)) if best_ben else (best_mal["similarity"] if best_mal else 0)
        method = f"embedding similarity ({backend_name()}) vs {len(names)} reference families"
    else:
        # heuristic: noisy-OR over distinct sensitive categories
        # weak categories (reflection, crypto, device ids...) are common in benign apps
        strong = [w for w in cat_weight.values() if w >= 0.55]
        weak = [w for w in cat_weight.values() if w < 0.55]
        score = 100 * (1 - np.prod([1 - (w - 0.3) * 0.9 for w in strong])) if strong else 0.0
        score = min(100.0, score + 3 * len(weak))
        method = "sensitive-API heuristic (no reference families built yet)"

    # snippets for code viewer / LLM (top 8 classes)
    snippets, seen = [], set()
    for w, m, calls in flagged:
        if m.class_name in seen:
            continue
        seen.add(m.class_name)
        apis = sorted({c["api"] for c in calls})
        api_short = sorted({a.split(".")[-1] for a in apis})
        snip = {
            "method": method_id(m), "class": java_class_name(m.class_name), "apis": apis,
            "categories": sorted({c["category"] for c in calls}), "weight": round(w, 2),
            "smali": smali_text(m, 120),
            "java": _java_snippet(ctx.get("jadx_dir"), m.class_name, api_short),
        }
        snippets.append(snip)
        if len(snippets) >= 8:
            break

    return {
        "score": round(float(score), 1),
        "method": method,
        "family_match": family,
        "sensitive_categories": dict(cat_weight),
        "flagged_method_count": len(flagged),
        "snippets": snippets,
        "fingerprint": simhash64(methods),
    }
