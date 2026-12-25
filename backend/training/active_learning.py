"""List analysed APKs the system is least sure about (score near the 50 boundary).
Label these first, add them to data/raw, and retrain."""
from app.db import Analysis, SessionLocal


def main(n=20):
    with SessionLocal() as s:
        rows = s.query(Analysis).filter(Analysis.status == "done", Analysis.risk_score.isnot(None)).all()
    rows.sort(key=lambda a: abs(a.risk_score - 50))
    print(f"{'uncertainty':>11}  {'score':>5}  package / file")
    for a in rows[:n]:
        print(f"{1 - abs(a.risk_score - 50) / 50:11.2f}  {a.risk_score:5.1f}  {a.package}  ({a.filename}, {a.id})")


if __name__ == "__main__":
    main()
