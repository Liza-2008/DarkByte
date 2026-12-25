"""4.3 Call-graph / control-flow features + Graph Neural Network.

Node features (7): external, android_api, sensitive_weight, reflection,
dynamic_code, log(in_degree+1), log(out_degree+1).
Model: 3-layer GCN + mean/max pooling (models/gnn.pt, train with
training/train_gnn.py). Without a trained model a structural heuristic is used.
"""
import math
from collections import deque

import networkx as nx
import numpy as np

from ..config import settings
from .knowledge import SENSITIVE_APIS

SENS = {(c, n): v for (c, n), v in SENSITIVE_APIS.items()}
ENTRY_NAMES = {"onCreate", "onReceive", "onStartCommand", "onBind", "onAccessibilityEvent",
               "onNotificationPosted", "run", "doInBackground", "onEnabled", "handleMessage"}
MAX_NODES = 60000


def _sens(node):
    v = SENS.get((node.class_name, node.name))
    return v if v else (None, 0.0)


def node_features(G: nx.DiGraph):
    nodes = list(G.nodes())
    idx = {n: i for i, n in enumerate(nodes)}
    X = np.zeros((len(nodes), 7), dtype=np.float32)
    for n, i in idx.items():
        cat, w = _sens(n)
        X[i] = [
            1.0 if n.is_external() else 0.0,
            1.0 if n.is_android_api() else 0.0,
            w,
            1.0 if cat == "reflection" else 0.0,
            1.0 if cat == "dynamic_code" else 0.0,
            math.log1p(G.in_degree(n)),
            math.log1p(G.out_degree(n)),
        ]
    edges = np.array([[idx[u], idx[v]] for u, v in G.edges()], dtype=np.int64).T if G.number_of_edges() else np.zeros((2, 0), dtype=np.int64)
    return X, edges


def prune(G: nx.DiGraph) -> nx.DiGraph:
    """Keep internal methods + external sensitive ones (drops thousands of framework leaf nodes)."""
    keep = [n for n in G.nodes() if not n.is_external() or _sens(n)[1] > 0]
    H = G.subgraph(keep).copy()
    if H.number_of_nodes() > MAX_NODES:
        top = sorted(H.nodes(), key=lambda n: -H.degree(n))[:MAX_NODES]
        H = H.subgraph(top).copy()
    return H


# --------------------------------------------------------------- GNN model
def build_gnn():
    import torch
    from torch_geometric.nn import GCNConv, global_max_pool, global_mean_pool

    class CallGraphGNN(torch.nn.Module):
        def __init__(self, in_dim=7, hid=64):
            super().__init__()
            self.c1, self.c2, self.c3 = GCNConv(in_dim, hid), GCNConv(hid, hid), GCNConv(hid, hid)
            self.head = torch.nn.Sequential(torch.nn.Linear(hid * 2, 64), torch.nn.ReLU(),
                                            torch.nn.Dropout(0.3), torch.nn.Linear(64, 1))

        def forward(self, x, edge_index, batch):
            x = self.c1(x, edge_index).relu()
            x = self.c2(x, edge_index).relu()
            x = self.c3(x, edge_index).relu()
            g = torch.cat([global_mean_pool(x, batch), global_max_pool(x, batch)], dim=1)
            return self.head(g).squeeze(-1)

    return CallGraphGNN


def _gnn_predict(X, E):
    p = settings.models_dir / "gnn.pt"
    if not p.exists():
        return None
    try:
        import torch
        Model = build_gnn()
        m = Model()
        m.load_state_dict(torch.load(p, map_location="cpu"))
        m.eval()
        with torch.no_grad():
            logit = m(torch.tensor(X), torch.tensor(E), torch.zeros(len(X), dtype=torch.long))
        return float(torch.sigmoid(logit).item())
    except Exception as e:  # noqa
        print("GNN inference failed:", e)
        return None


# --------------------------------------------------------------- analysis
def analyse_cfg(ctx: dict) -> dict:
    G = prune(ctx["callgraph"])
    n, e = G.number_of_nodes(), G.number_of_edges()

    sensitive_nodes = [x for x in G.nodes() if _sens(x)[1] > 0]
    reflection = [x for x in sensitive_nodes if _sens(x)[0] == "reflection"]
    dyn = [x for x in sensitive_nodes if _sens(x)[0] == "dynamic_code"]

    # cycles: strongly connected components that touch a sensitive API caller
    sens_callers = {p for s in sensitive_nodes for p in G.predecessors(s)}
    sccs = [c for c in nx.strongly_connected_components(G) if len(c) > 1]
    sens_cycles = sum(1 for c in sccs if c & sens_callers)

    # nesting depth: BFS from component entry points to sensitive APIs
    entries = [x for x in G.nodes() if not x.is_external() and x.name in ENTRY_NAMES]
    depth_of = {}
    dq = deque((x, 0) for x in entries)
    seen = set(entries)
    while dq:
        node, d = dq.popleft()
        if _sens(node)[1] > 0:
            depth_of[node] = min(depth_of.get(node, 99), d)
        if d >= 25:
            continue
        for nb in G.successors(node):
            if nb not in seen:
                seen.add(nb)
                dq.append((nb, d + 1))
    depths = list(depth_of.values())
    reachable_sensitive = len(depth_of)

    # reflection that sits on a path to a sensitive API (hiding behaviour)
    refl_chain = sum(1 for r in reflection for p in G.predecessors(r)
                     if any(_sens(s)[1] >= 0.5 for s in G.successors(p)))

    feats = {
        "nodes": n, "edges": e, "sensitive_api_nodes": len(sensitive_nodes),
        "reachable_sensitive_from_entry": reachable_sensitive,
        "max_sensitive_depth": max(depths) if depths else 0,
        "mean_sensitive_depth": round(float(np.mean(depths)), 2) if depths else 0,
        "cycles_with_sensitive": sens_cycles, "scc_count": len(sccs),
        "reflection_calls": len(reflection), "reflection_near_sensitive": refl_chain,
        "dynamic_code_loading": len(dyn),
    }

    X, E = node_features(G)
    prob = _gnn_predict(X, E) if n else None
    if prob is not None:
        score, method = prob * 100, "GNN (GCN) on call graph"
    else:
        s = 0.0
        s += min(reachable_sensitive, 15) / 15 * 35
        s += min(refl_chain, 5) / 5 * 20
        s += (20 if dyn else 0)
        s += min(sens_cycles, 3) / 3 * 10
        s += min(feats["max_sensitive_depth"], 12) / 12 * 15
        score, method = s, "structural heuristic (no trained GNN yet)"

    return {"score": round(float(score), 1), "method": method, "features": feats}
