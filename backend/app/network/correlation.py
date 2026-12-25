"""Stage 8 — fraud-network correlation.

Every analysed APK stores its indicators (indexed). A new APK is matched by
indexed lookups; code fingerprints also match by Hamming distance <= 4.
"""
from collections import defaultdict

from sqlalchemy.orm import Session

from ..db import Analysis, Indicator
from ..features.knowledge import BENIGN_HOSTS

CODE_FP_MAX_HAMMING = 4
WEAK_CERT_MARKERS = ("android debug", "test", "unknown")


def extract_indicators(R: dict) -> list[tuple[str, str]]:
    st = R.get("strings") or {}
    dyn = R.get("dynamic") or {}
    ind = set()

    def benign(h):
        return any(h == b or h.endswith("." + b) for b in BENIGN_HOSTS)

    for d in st.get("domains", []) + dyn.get("contacted_domains", []):
        d = d.lower().strip(".")
        if d and not benign(d):
            ind.add(("domain", d))
    for ip in st.get("ips", []):
        ind.add(("ip", ip))
    for p in st.get("phones", []):
        ind.add(("phone", p))
    for u in st.get("upi_ids", []):
        ind.add(("upi", u))
    for t in st.get("telegram_bots", []):
        ind.add(("telegram_bot", t.split(":")[0]))
    for c in (R.get("apk") or {}).get("certificates", []):
        if not any(m in (c.get("subject") or "").lower() for m in WEAK_CERT_MARKERS):
            ind.add(("cert", c["sha256"]))
    fp = (R.get("code") or {}).get("fingerprint")
    if fp:
        ind.add(("code_fp", fp))
    return sorted(ind)


def _hamming(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def correlate(s: Session, aid: str, R: dict) -> dict:
    inds = extract_indicators(R)
    s.query(Indicator).filter(Indicator.analysis_id == aid).delete()
    s.add_all(Indicator(analysis_id=aid, type=t, value=v) for t, v in inds)
    s.commit()

    matches = defaultdict(list)          # other_aid -> [(type, value)]
    exact = [(t, v) for t, v in inds if t != "code_fp"]
    for t, v in exact:
        for row in s.query(Indicator).filter(Indicator.type == t, Indicator.value == v,
                                             Indicator.analysis_id != aid).limit(200):
            matches[row.analysis_id].append({"type": t, "value": v})
    fp = (R.get("code") or {}).get("fingerprint")
    if fp:
        for row in s.query(Indicator).filter(Indicator.type == "code_fp", Indicator.analysis_id != aid):
            d = _hamming(fp, row.value)
            if d <= CODE_FP_MAX_HAMMING:
                matches[row.analysis_id].append({"type": "code_fp", "value": f"{row.value} (hamming {d})"})

    linked = []
    for other, shared in matches.items():
        a = s.get(Analysis, other)
        if not a:
            continue
        linked.append({"id": a.id, "package": a.package, "app_name": a.app_name, "sha256": a.sha256,
                       "risk_score": a.risk_score, "severity": a.severity, "shared": shared})
    linked.sort(key=lambda x: -len(x["shared"]))
    return {"indicators": [{"type": t, "value": v} for t, v in inds], "linked_samples": len(linked),
            "links": linked[:50], "campaign": len(linked) >= 2}


def build_graph(s: Session, aid: str) -> dict:
    """Force-graph JSON: APK nodes + indicator nodes, 1 hop from this APK (+ links among those APKs)."""
    mine = s.query(Indicator).filter(Indicator.analysis_id == aid).all()
    keys = {(i.type, i.value) for i in mine if i.type != "code_fp"}
    apk_ids = {aid}
    rows = []
    for t, v in keys:
        for r in s.query(Indicator).filter(Indicator.type == t, Indicator.value == v).limit(200):
            apk_ids.add(r.analysis_id)
            rows.append(r)
    # fingerprint neighbours
    my_fp = [i.value for i in mine if i.type == "code_fp"]
    if my_fp:
        for r in s.query(Indicator).filter(Indicator.type == "code_fp"):
            if r.analysis_id != aid and _hamming(my_fp[0], r.value) <= CODE_FP_MAX_HAMMING:
                apk_ids.add(r.analysis_id)
                rows.append(Indicator(analysis_id=r.analysis_id, type="code_fp", value=my_fp[0]))
                rows.append(Indicator(analysis_id=aid, type="code_fp", value=my_fp[0]))

    nodes, links, ind_nodes = [], [], {}
    for x in apk_ids:
        a = s.get(Analysis, x)
        if a:
            nodes.append({"id": a.id, "kind": "apk", "label": a.app_name or a.package or a.filename,
                          "package": a.package, "risk": a.risk_score, "severity": a.severity, "current": a.id == aid})
    for r in rows:
        nid = f"{r.type}:{r.value}"
        if nid not in ind_nodes:
            ind_nodes[nid] = {"id": nid, "kind": "indicator", "type": r.type, "label": r.value[:40]}
        links.append({"source": r.analysis_id, "target": nid, "type": r.type})
    # keep only indicators that connect 2+ APKs, plus all of the current APK's indicators
    deg = defaultdict(set)
    for l in links:
        deg[l["target"]].add(l["source"])
    keep = {n for n, srcs in deg.items() if len(srcs) >= 2 or aid in srcs}
    links = [dict(t) for t in {tuple(sorted(l.items())) for l in links if l["target"] in keep}]
    nodes += [n for k, n in ind_nodes.items() if k in keep]
    return {"nodes": nodes, "links": links}
