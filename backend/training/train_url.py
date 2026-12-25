"""Step 3: URL classifier on lexical features.

CSV with columns url,label (1 = phishing / C2, 0 = benign). Public sources:
PhishTank / OpenPhish exports + URLhaus (malicious) and Tranco top sites (benign).
"""
import argparse
import csv

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.model_selection import train_test_split

from app.config import settings
from app.features.strings_urls import url_lexical

from .common import metrics


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    a = ap.parse_args()
    rows = list(csv.DictReader(open(a.csv, encoding="utf-8", errors="ignore")))
    X = np.array([url_lexical(r["url"] if "://" in r["url"] else "http://" + r["url"]) for r in rows])
    y = np.array([int(r["label"]) for r in rows])
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    clf = GradientBoostingClassifier(n_estimators=300, max_depth=3).fit(Xtr, ytr)
    print("URL model test:", metrics(yte, clf.predict_proba(Xte)[:, 1]))
    joblib.dump(clf, settings.models_dir / "url_model.joblib")


if __name__ == "__main__":
    main()
