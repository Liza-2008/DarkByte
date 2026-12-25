"""Step 4: train the call-graph GNN (PyTorch Geometric)."""
import argparse

import numpy as np
import torch
from torch_geometric.data import Data
from torch_geometric.loader import DataLoader

from app.config import settings
from app.features.cfg_gnn import build_gnn

from .common import load, metrics, read_index


def to_data(row):
    d = load(row)
    return Data(x=torch.tensor(d["X"]), edge_index=torch.tensor(d["E"]).long(), y=torch.tensor([float(d["label"])]))


def evaluate(model, loader, dev):
    model.eval(); ys, ps = [], []
    with torch.no_grad():
        for b in loader:
            b = b.to(dev)
            ps += torch.sigmoid(model(b.x, b.edge_index, b.batch)).cpu().tolist()
            ys += b.y.cpu().tolist()
    return metrics(ys, ps)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=30)
    ap.add_argument("--batch", type=int, default=8)
    a = ap.parse_args()
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    tr = [to_data(r) for r in read_index("train")]
    va = [to_data(r) for r in read_index("val")]
    pos = sum(d.y.item() for d in tr); neg = len(tr) - pos
    Model = build_gnn()
    model = Model().to(dev)
    opt = torch.optim.Adam(model.parameters(), lr=1e-3, weight_decay=1e-4)
    lossf = torch.nn.BCEWithLogitsLoss(pos_weight=torch.tensor(neg / max(pos, 1), device=dev))
    trl = DataLoader(tr, batch_size=a.batch, shuffle=True)
    val = DataLoader(va, batch_size=a.batch)
    best = -1
    for ep in range(a.epochs):
        model.train(); tot = 0
        for b in trl:
            b = b.to(dev)
            opt.zero_grad()
            loss = lossf(model(b.x, b.edge_index, b.batch), b.y)
            loss.backward(); opt.step(); tot += loss.item()
        m = evaluate(model, val, dev)
        print(f"epoch {ep+1} loss {tot/len(trl):.4f} val {m}")
        if (m["auc_roc"] or 0) > best:
            best = m["auc_roc"] or 0
            torch.save(model.state_dict(), settings.models_dir / "gnn.pt")
    print("best val AUC", best)


if __name__ == "__main__":
    main()
