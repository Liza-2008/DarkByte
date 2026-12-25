"""Runs the 9-stage DarkByte pipeline and records progress in the DB.

A failure in any stage after Stage 1 is logged and the pipeline continues
with whatever it has — a missing emulator must not block a static verdict.
"""
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

from ..db import Analysis, SessionLocal
from ..dynamic.sandbox import run_sandbox
from ..dynamic.sequence_model import score_sequence
from ..features.cfg_gnn import analyse_cfg
from ..features.code_embeddings import analyse_code
from ..features.permissions import analyse_permissions
from ..features.strings_urls import analyse_strings
from ..genai.reasoning import run_genai
from ..network.correlation import correlate
from ..report.pdf import build_report
from ..scoring.risk import compute_risk
from ..visual.brand import analyse_brand
from .unpack import unpack_apk

STAGES = {
    1: "APK Ingestion & Unpacking",
    2: "Feature Extraction",
    3: "Static ML Analysis",
    4: "Dynamic Sandbox Analysis",
    5: "Visual Brand-Impersonation Check",
    6: "GenAI Reasoning Layer",
    7: "Risk Score Computation",
    8: "Fraud Network Correlation",
    9: "Report Generation",
}


class Tracker:
    def __init__(self, aid: str):
        self.aid = aid
        self.t0 = time.time()

    def _update(self, **kw):
        with SessionLocal() as s:
            a = s.get(Analysis, self.aid)
            for k, v in kw.items():
                setattr(a, k, v)
            s.commit()

    def log(self, stage: int, status: str, msg: str = ""):
        with SessionLocal() as s:
            a = s.get(Analysis, self.aid)
            logs = list(a.stage_log or [])
            logs = [l for l in logs if not (l["stage"] == stage and l["status"] == "running")]
            logs.append({"stage": stage, "name": STAGES[stage], "status": status, "msg": msg[:500],
                         "t": round(time.time() - self.t0, 1)})
            a.stage_log = logs
            a.stage = stage
            a.stage_name = STAGES[stage]
            a.status = "running"
            a.progress = round((stage - (0 if status != "running" else 1)) / 9 * 100, 1)
            s.commit()


def run_pipeline(aid: str, apk_path: str):
    tr = Tracker(aid)
    job_dir = Path(apk_path).parent
    art = job_dir / "artifacts"
    art.mkdir(exist_ok=True)
    R: dict = {"stages": {}}

    def stage(n, fn, fatal=False):
        tr.log(n, "running")
        try:
            out = fn()
            tr.log(n, "done", out if isinstance(out, str) else "")
            R["stages"][n] = "done"
        except Exception as e:  # noqa
            traceback.print_exc()
            msg = f"{type(e).__name__}: {e}"
            tr.log(n, "failed", msg)
            R["stages"][n] = "failed"
            if fatal:
                raise

    try:
        # ---------- 1. ingestion + unpacking ----------
        def s1():
            R["apk"] = unpack_apk(apk_path, job_dir)
            tr._update(package=R["apk"]["package"], app_name=R["apk"]["app_name"])
            return f"{R['apk']['package']} | {R['apk']['n_classes']} classes"
        stage(1, s1, fatal=True)
        ctx = R["apk"].pop("_ctx")  # androguard objects, kept out of the JSON

        # ---------- 2. feature extraction (5 streams) ----------
        def s2():
            R["features"] = {
                "permissions": ctx["permissions"],
                "n_methods": ctx["n_methods"],
                "n_strings": len(ctx["strings"]),
                "callgraph_nodes": ctx["callgraph"].number_of_nodes(),
                "callgraph_edges": ctx["callgraph"].number_of_edges(),
                "ui_stream": "captured in Stage 4",
            }
            return "permissions, smali corpus, call graph, strings extracted"
        stage(2, s2)

        # ---------- 3. static ML ----------
        def s3():
            errors = []
            for key, fn in (("permissions", lambda: analyse_permissions(ctx["permissions"])),
                            ("code", lambda: analyse_code(ctx, job_dir)),
                            ("cfg", lambda: analyse_cfg(ctx)),
                            ("strings", lambda: analyse_strings(ctx))):
                try:
                    R[key] = fn()
                except Exception as e:  # noqa — one model failing must not drop the others
                    traceback.print_exc()
                    R[key] = {"score": 0.0, "method": f"failed: {e}"}
                    errors.append(key)
            if errors:
                raise RuntimeError("sub-analyses failed: " + ", ".join(errors))
            return (f"perm={R['permissions']['score']:.0f} code={R['code']['score']:.0f} "
                    f"cfg={R['cfg']['score']:.0f} strings={R['strings']['score']:.0f}")
        stage(3, s3)

        # ---------- 4. dynamic sandbox ----------
        def s4():
            R["dynamic"] = run_sandbox(apk_path, R["apk"]["package"], art, R["apk"])
            if not R["apk"].get("app_name") or R["apk"]["app_name"] == "None":
                R["apk"]["app_name"] = R["apk"]["package"]
            tr._update(package=R["apk"]["package"], app_name=R["apk"]["app_name"])  # fix6
            if R["dynamic"].get("ran"):
                R["dynamic"]["sequence"] = score_sequence(R["dynamic"]["events"])
                # raw events go to disk (used for training the sequence model)
                import json
                (art / "events.json").write_text(json.dumps(R["dynamic"]["events"]))
                return f"{len(R['dynamic']['events'])} runtime events, {len(R['dynamic']['screenshots'])} screens"
            return "skipped: " + R["dynamic"].get("reason", "")
        stage(4, s4)
        R.setdefault("dynamic", {"ran": False, "reason": "stage failed", "events": [], "screenshots": []})

        # ---------- 5. brand impersonation ----------
        def s5():
            R["visual"] = analyse_brand(R["apk"], R["dynamic"].get("screenshots", []), ctx, art)
            return f"impersonation={R['visual']['score']:.0f} target={R['visual'].get('target_brand')}"
        stage(5, s5)

        # ---------- 6. GenAI reasoning ----------
        def s6():
            R["genai"] = run_genai(R, ctx, art)
            return R["genai"].get("provider", "")
        stage(6, s6)

        # ---------- 7. risk score ----------
        def s7():
            R["risk"] = compute_risk(R)
            tr._update(risk_score=R["risk"]["score"], severity=R["risk"]["severity"])
            return f"{R['risk']['score']:.0f}/100 {R['risk']['severity']}"
        stage(7, s7)

        # ---------- 8. fraud network ----------
        def s8():
            with SessionLocal() as s:
                R["network"] = correlate(s, aid, R)
            return f"{R['network']['linked_samples']} linked samples"
        stage(8, s8)

        # ---------- 9. report ----------
        def s9():
            build_report(aid, R, job_dir / "report.pdf", art)
            return "report.pdf generated"
        stage(9, s9)

        R.get("dynamic", {}).pop("events", None)
        tr._update(status="done", progress=100.0, result=_jsonable(R),
                   finished_at=datetime.now(timezone.utc))
    except Exception as e:  # noqa
        (R.get("dynamic") or {}).pop("events", None)
        tr._update(status="failed", error=f"{type(e).__name__}: {e}", result=_jsonable(R),
                   finished_at=datetime.now(timezone.utc))


def _jsonable(o):
    import numpy as np
    if isinstance(o, dict):
        return {str(k): _jsonable(v) for k, v in o.items() if not str(k).startswith("_")}
    if isinstance(o, (list, tuple, set)):
        return [_jsonable(v) for v in o]
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    if isinstance(o, (str, int, float, bool)) or o is None:
        return o
    return str(o)
