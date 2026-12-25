"""Step 5: run the sandbox over dataset APKs and save runtime event logs.

Slow (≈ SANDBOX_DURATION_SEC per APK). Run overnight. Resumable.
"""
import argparse
import json
import random
import tempfile
from pathlib import Path

from app.dynamic.sandbox import run_sandbox
from app.pipeline.tools import sandbox_ready
from app.pipeline.unpack import unpack_apk

from .common import DYN, read_index


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=300)
    a = ap.parse_args()
    ok, why = sandbox_ready()
    if not ok:
        raise SystemExit("sandbox not ready: " + why)
    DYN.mkdir(parents=True, exist_ok=True)
    rows = read_index()
    random.Random(0).shuffle(rows)
    done = 0
    for r in rows:
        out = DYN / f"{r['sha256']}.json"
        if out.exists():
            continue
        with tempfile.TemporaryDirectory() as td:
            art = Path(td) / "artifacts"; art.mkdir()
            try:
                info = unpack_apk(r["path"], Path(td), light=True)
                info.pop("_ctx")
                res = run_sandbox(r["path"], info["package"], art, info)
            except Exception as e:  # noqa
                print("fail", r["path"], e); continue
        json.dump({"label": int(r["label"]), "family": r["family"], "split": r["split"], "ran": res.get("ran"),
                   "events": res.get("events", []), "reason": res.get("reason")}, open(out, "w"))
        done += 1
        print(done, r["family"], res.get("ran"), len(res.get("events", [])))
        if done >= a.limit:
            break


if __name__ == "__main__":
    main()
