"""DarkByte REST API.

POST /api/analyze                 upload APK -> {id}
GET  /api/analyses                history (search by ?q=)
GET  /api/analyses/{id}           status + full result
GET  /api/analyses/{id}/report    PDF investigation report
GET  /api/analyses/{id}/compliance?fmt=json|csv   CERT-In / cybercrime export
GET  /api/analyses/{id}/network   fraud-network graph
GET  /api/analyses/{id}/files/{name}   screenshots / comparison images
GET  /api/health                  tool + sandbox + LLM status
"""
import hashlib
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from sqlalchemy import or_

from .config import settings
from .db import Analysis, SessionLocal, init_db
from .network.correlation import build_graph
from .pipeline.orchestrator import run_pipeline
from .pipeline.tools import tool_status
from .report.compliance import compliance_csv, compliance_json

app = FastAPI(title="DarkByte API", version="1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# One worker: emulator can run only one sample at a time safely.
executor = ThreadPoolExecutor(max_workers=1)


@app.on_event("startup")
def _startup():
    init_db()


def _get(aid: str) -> Analysis:
    with SessionLocal() as s:
        a = s.get(Analysis, aid)
        if not a:
            raise HTTPException(404, "analysis not found")
        return a


def _summary(a: Analysis) -> dict:
    return {
        "id": a.id, "filename": a.filename, "sha256": a.sha256, "package": a.package,
        "app_name": a.app_name, "status": a.status, "stage": a.stage, "stage_name": a.stage_name,
        "progress": a.progress, "risk_score": a.risk_score, "severity": a.severity,
        "created_at": a.created_at.isoformat() if a.created_at else None, "error": a.error,
    }


@app.get("/api/health")
def health():
    return tool_status()


@app.post("/api/analyze")
async def analyze(file: UploadFile = File(...)):
    if not file.filename.lower().endswith((".apk", ".apks", ".xapk")):
        raise HTTPException(400, "Please upload an .apk file")
    with SessionLocal() as s:
        a = Analysis(filename=file.filename)
        s.add(a)
        s.commit()
        aid = a.id

    job_dir = settings.work_dir / aid
    job_dir.mkdir(parents=True, exist_ok=True)
    apk_path = job_dir / "sample.apk"
    h = hashlib.sha256()
    size = 0
    with open(apk_path, "wb") as out:
        while chunk := await file.read(1 << 20):
            size += len(chunk)
            if size > settings.max_upload_mb << 20:
                raise HTTPException(413, "File too large")
            h.update(chunk)
            out.write(chunk)

    with SessionLocal() as s:
        a = s.get(Analysis, aid)
        a.sha256 = h.hexdigest()
        s.commit()

    executor.submit(run_pipeline, aid, str(apk_path))
    return {"id": aid, "sha256": h.hexdigest()}


@app.get("/api/analyses")
def list_analyses(q: str = "", limit: int = 100):
    with SessionLocal() as s:
        qry = s.query(Analysis)
        if q:
            like = f"%{q}%"
            qry = qry.filter(or_(Analysis.package.ilike(like), Analysis.filename.ilike(like),
                                 Analysis.sha256.ilike(like), Analysis.app_name.ilike(like)))
        return [_summary(a) for a in qry.order_by(Analysis.created_at.desc()).limit(limit)]


@app.get("/api/analyses/{aid}")
def get_analysis(aid: str):
    a = _get(aid)
    d = _summary(a)
    d["stage_log"] = a.stage_log or []
    d["result"] = a.result
    return d


@app.get("/api/analyses/{aid}/report")
def get_report(aid: str):
    p = settings.work_dir / aid / "report.pdf"
    if not p.exists():
        raise HTTPException(404, "report not ready")
    return FileResponse(p, media_type="application/pdf", filename=f"DarkByte_{aid[:8]}.pdf")


@app.get("/api/analyses/{aid}/compliance")
def get_compliance(aid: str, fmt: str = "json"):
    a = _get(aid)
    if not a.result:
        raise HTTPException(404, "analysis not finished")
    if fmt == "csv":
        return PlainTextResponse(compliance_csv(a), media_type="text/csv",
                                 headers={"Content-Disposition": f"attachment; filename=incident_{aid[:8]}.csv"})
    return compliance_json(a)


@app.get("/api/analyses/{aid}/network")
def get_network(aid: str):
    _get(aid)
    with SessionLocal() as s:
        return build_graph(s, aid)


@app.get("/api/analyses/{aid}/files/{name}")
def get_file(aid: str, name: str):
    base = (settings.work_dir / aid / "artifacts").resolve()
    p = (base / name).resolve()
    if base not in p.parents or not p.exists():
        raise HTTPException(404)
    return FileResponse(p)


@app.delete("/api/analyses/{aid}")
def delete_analysis(aid: str):
    with SessionLocal() as s:
        a = s.get(Analysis, aid)
        if not a:
            raise HTTPException(404)
        s.delete(a)
        s.commit()
    shutil.rmtree(settings.work_dir / aid, ignore_errors=True)
    return {"ok": True}
