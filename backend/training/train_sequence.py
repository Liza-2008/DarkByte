"""Step 6: Transformer over ordered runtime API calls."""
import argparse
import json
from collections import Counter

import torch

from app.config import settings
from app.dynamic.sequence_model import MAX_LEN, build_transformer, tokens

from .common import DYN, metrics


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=20)
    a = ap.parse_args()
    data = [json.load(open(p)) for p in DYN.glob("*.json")]
    data = [d for d in data if d.get("ran")]
    tr = [d for d in data if d["split"] == "train"]
    va = [d for d in data if d["split"] != "train"]
    cnt = Counter(t for d in tr for t in tokens(d["events"]))
    vocab = {t: i + 2 for i, (t, c) in enumerate(cnt.most_common()) if c >= 2}   # 0 pad, 1 unk
    json.dump(vocab, open(settings.models_dir / "seq_vocab.json", "w"))

    def enc(d):
        ids = [vocab.get(t, 1) for t in tokens(d["events"])] or [1]
        return ids + [0] * (MAX_LEN - len(ids))

    Xtr = torch.tensor([enc(d) for d in tr]); ytr = torch.tensor([float(d["label"]) for d in tr])
    Xva = torch.tensor([enc(d) for d in va]); yva = [d["label"] for d in va]
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    model = build_transformer(len(vocab) + 2)().to(dev)
    opt = torch.optim.AdamW(model.parameters(), lr=3e-4)
    lossf = torch.nn.BCEWithLogitsLoss()
    best = -1
    for ep in range(a.epochs):
        model.train()
        perm = torch.randperm(len(Xtr))
        for i in range(0, len(perm), 16):
            idx = perm[i:i + 16]
            opt.zero_grad()
            loss = lossf(model(Xtr[idx].to(dev)), ytr[idx].to(dev))
            loss.backward(); opt.step()
        model.eval()
        with torch.no_grad():
            p = torch.sigmoid(model(Xva.to(dev))).cpu().tolist() if len(Xva) else []
        m = metrics(yva, p) if p else {}
        print(f"epoch {ep+1} val {m}")
        if (m.get("auc_roc") or 0) >= best:
            best = m.get("auc_roc") or 0
            torch.save(model.state_dict(), settings.models_dir / "seq_transformer.pt")


if __name__ == "__main__":
    main()
