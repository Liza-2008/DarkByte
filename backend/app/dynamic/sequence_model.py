"""Section 5 — Transformer classifier over ordered runtime API calls.

Each API call is a token (like a word in a sentence). Model file:
models/seq_transformer.pt + models/seq_vocab.json (training/train_sequence.py).
Without a trained model, ordered behaviour patterns are scored instead.
"""
import json

import numpy as np

from ..config import settings

MAX_LEN = 512
PATTERNS = [
    # (name, test(events) -> bool, weight, explanation)
    ("otp_exfiltration", lambda c, ev: _after(ev, "sms_intercept", ("network", "sms_send")), 0.95,
     "Read an incoming OTP SMS and then sent data out"),
    ("overlay_with_accessibility", lambda c, ev: c.get("overlay") and c.get("accessibility"), 0.85,
     "Drew overlays while using Accessibility (banking overlay attack)"),
    ("sms_forwarding", lambda c, ev: c.get("sms_send"), 0.7, "Sent SMS messages silently"),
    ("dropper", lambda c, ev: c.get("install_pkg") or (c.get("dynamic_code") and c.get("network")), 0.7,
     "Downloaded / loaded additional code at runtime"),
    ("device_admin_abuse", lambda c, ev: c.get("device_admin"), 0.65, "Used Device Admin APIs"),
    ("icon_hiding", lambda c, ev: c.get("hide_icon"), 0.6, "Changed component state (typical icon hiding)"),
    ("accessibility_scraping", lambda c, ev: c.get("accessibility", 0) > 5, 0.7, "Read screen content via Accessibility"),
    ("ssl_tampering", lambda c, ev: c.get("ssl_bypass"), 0.45, "Disabled TLS hostname verification"),
    ("shell_exec", lambda c, ev: c.get("shell_exec"), 0.5, "Executed shell commands"),
    ("screen_capture", lambda c, ev: c.get("screen_capture"), 0.6, "Started screen capture"),
    ("identity_harvest", lambda c, ev: c.get("device_id") and c.get("network"), 0.4, "Collected device IDs with network activity"),
    ("in_memory_code_loading", lambda c, ev: any("InMemoryDexClassLoader" in e.get("api","") for e in ev), 0.65,
     "Loaded hidden code directly into memory (packer / dropper)"),
    ("hidden_api_bypass", lambda c, ev: any("hiddenapibypass" in (e.get("api","")+" ".join(e.get("args",[]))).lower() for e in ev), 0.6,
     "Bypassed Android hidden-API restrictions"),
]
SUSPICIOUS = {"sms_send", "sms_intercept", "accessibility", "overlay", "device_admin", "hide_icon",
              "install_pkg", "dynamic_code", "shell_exec", "screen_capture", "clipboard", "call"}


def _after(ev, first, then):
    t = min((e["t"] for e in ev if e["cat"] == first), default=None)
    return t is not None and any(e["cat"] in then and e["t"] >= t for e in ev)


def tokens(events) -> list[str]:
    return [e["api"] for e in sorted(events, key=lambda x: x["t"])][:MAX_LEN]


def build_transformer(vocab_size: int):
    import torch
    import torch.nn as nn

    class SeqClassifier(nn.Module):
        def __init__(self, d=128, heads=4, layers=3):
            super().__init__()
            self.emb = nn.Embedding(vocab_size, d, padding_idx=0)
            self.pos = nn.Embedding(MAX_LEN + 1, d)
            layer = nn.TransformerEncoderLayer(d, heads, d * 2, dropout=0.2, batch_first=True)
            self.enc = nn.TransformerEncoder(layer, layers)
            self.cls = nn.Parameter(torch.zeros(1, 1, d))
            self.head = nn.Linear(d, 1)

        def forward(self, ids):
            B, L = ids.shape
            x = self.emb(ids) + self.pos(torch.arange(1, L + 1, device=ids.device))[None]
            x = torch.cat([self.cls.expand(B, -1, -1), x], 1)
            pad = torch.cat([torch.zeros(B, 1, dtype=torch.bool, device=ids.device), ids == 0], 1)
            h = self.enc(x, src_key_padding_mask=pad)
            return self.head(h[:, 0]).squeeze(-1)

    return SeqClassifier


def _model_predict(events):
    mp, vp = settings.models_dir / "seq_transformer.pt", settings.models_dir / "seq_vocab.json"
    if not (mp.exists() and vp.exists()):
        return None
    try:
        import torch
        vocab = json.loads(vp.read_text())
        ids = [vocab.get(t, 1) for t in tokens(events)] or [1]
        Model = build_transformer(len(vocab) + 2)
        m = Model()
        m.load_state_dict(torch.load(mp, map_location="cpu"))
        m.eval()
        with torch.no_grad():
            return float(torch.sigmoid(m(torch.tensor([ids]))).item())
    except Exception as e:  # noqa
        print("sequence model failed:", e)
        return None


def score_sequence(events: list[dict]) -> dict:
    cats = {}
    for e in events:
        cats[e["cat"]] = cats.get(e["cat"], 0) + 1

    hits = [{"pattern": n, "weight": w, "why": why} for n, f, w, why in PATTERNS if f(cats, events)]

    # delayed activation: nothing suspicious in first 20s, then suspicious later
    sus_t = sorted(e["t"] for e in events if e["cat"] in SUSPICIOUS)
    delayed = bool(sus_t) and sus_t[0] > 30
    if delayed:
        hits.append({"pattern": "delayed_activation", "weight": 0.5,
                     "why": f"First suspicious action only after {sus_t[0]:.0f}s (evasion / time bomb)"})

    prob = _model_predict(events)
    if prob is not None:
        score, method = prob * 100, "Transformer sequence classifier"
    else:
        score = 100 * (1 - np.prod([1 - h["weight"] for h in hits])) if hits else (5.0 if events else 0.0)
        method = "ordered behaviour patterns (no trained Transformer yet)"
    return {"score": round(float(score), 1), "method": method, "patterns": hits,
            "first_suspicious_t": sus_t[0] if sus_t else None}
