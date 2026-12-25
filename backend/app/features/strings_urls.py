"""4.4 String & URL features + indicator extraction (feeds fraud network).

URL classifier: models/url_model.joblib if trained (training/train_url.py on
a phishing/C2 URL CSV), else a lexical heuristic.
"""
import base64
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse as _urlparse


def urlparse(u):
    try:
        return _urlparse(u)
    except ValueError:
        return _urlparse("http://invalid.invalid/")

import numpy as np

from ..config import settings
from .knowledge import BENIGN_HOSTS, DYNAMIC_DNS, PHISH_WORDS, SUSPICIOUS_TLDS

URL_RE = re.compile(r"(?:https?|wss?|ftp)://[^\s\"'<>\\^`{|}]{3,300}", re.I)
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\-\s]?|0)?[6-9]\d{9}(?!\d)")
UPI_RE = re.compile(r"\b[a-zA-Z0-9.\-_]{2,64}@[a-zA-Z]{2,20}\b(?![.\w])")
EMAIL_RE = re.compile(r"\b[\w.+\-]+@[\w\-]+\.[\w.\-]+\b")
B64_RE = re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$")
TG_BOT_RE = re.compile(r"api\.telegram\.org/bot(\d{6,12}):[\w\-]{30,}")
TG_TOKEN_RE = re.compile(r"\b(\d{8,12}:AA[\w\-]{30,40})\b")
UPI_HANDLES = {"ybl", "ibl", "axl", "okaxis", "oksbi", "okhdfcbank", "okicici", "paytm", "upi", "apl",
               "yapl", "rapl", "ptyes", "ptaxis", "pthdfc", "ptsbi", "axisbank", "sbi", "icici", "hdfcbank",
               "kotak", "barodampay", "boi", "pnb", "unionbank", "cnrb", "indus", "freecharge", "jupiteraxis",
               "fbl", "idfcbank", "yesbank", "airtel", "jio", "waicici", "wahdfcbank", "superyes"}

_url_model = None
_url_loaded = False


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def url_lexical(u: str) -> list[float]:
    p = urlparse(u)
    host = (p.hostname or "").lower()
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    is_ip = 1.0 if IP_RE.fullmatch(host or "") else 0.0
    return [
        len(u), len(host), host.count("."), sum(ch.isdigit() for ch in u), u.count("-"),
        is_ip, 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        1.0 if any(d in host for d in DYNAMIC_DNS) else 0.0,
        sum(w in u.lower() for w in PHISH_WORDS), 1.0 if p.scheme == "http" else 0.0,
        1.0 if p.port and p.port not in (80, 443) else 0.0, entropy(host),
        1.0 if "api.telegram.org" in host else 0.0,
    ]


def _load_url_model():
    global _url_model, _url_loaded
    if not _url_loaded:
        p = settings.models_dir / "url_model.joblib"
        if p.exists():
            import joblib
            _url_model = joblib.load(p)
        _url_loaded = True
    return _url_model


def classify_url(u: str) -> float:
    m = _load_url_model()
    f = url_lexical(u)
    if m is not None:
        return float(m.predict_proba(np.array([f]))[0, 1])
    (_l, _hl, _dots, _dig, _dash, is_ip, bad_tld, ddns, phish, http, port, _ent, tg) = f
    s = 0.15 + 0.35 * is_ip + 0.25 * bad_tld + 0.35 * ddns + 0.08 * min(phish, 3) + 0.1 * http + 0.2 * port + 0.6 * tg
    return min(s, 0.99)


def _benign_host(host: str) -> bool:
    return any(host == b or host.endswith("." + b) for b in BENIGN_HOSTS)


def analyse_strings(ctx: dict) -> dict:
    strings = [s for s in ctx["strings"] if isinstance(s, str)]
    urls, ips, phones, upis, emails, b64, tg = set(), set(), set(), set(), set(), [], set()
    high_entropy = []

    for s in strings:
        if len(s) > 4000:
            s = s[:4000]
        urls.update(URL_RE.findall(s))
        for ip in IP_RE.findall(s):
            try:
                a = ipaddress.ip_address(ip)
                if not (a.is_private or a.is_loopback or a.is_unspecified or a.is_multicast) and ip.count(".") == 3 and not ip.startswith(("0.", "1.0.", "2.")):
                    ips.add(ip)
            except ValueError:
                pass
        for ph in PHONE_RE.findall(s):
            digits = re.sub(r"\D", "", ph)[-10:]
            if len(set(digits)) > 3:            # skip 9999999999 style constants
                phones.add("+91" + digits)
        for u in UPI_RE.findall(s):
            if u.split("@")[1].lower() in UPI_HANDLES:
                upis.add(u.lower())
        emails.update(EMAIL_RE.findall(s))
        for m in TG_BOT_RE.findall(s) + TG_TOKEN_RE.findall(s):
            tg.add(m)
        st = s.strip()
        if B64_RE.match(st):
            try:
                dec = base64.b64decode(st + "=" * (-len(st) % 4))
                printable = sum(32 <= b < 127 for b in dec) / max(len(dec), 1)
                b64.append({"value": st[:80], "decoded_preview": dec[:80].decode("latin1") if printable > 0.85 else None})
            except Exception:  # noqa
                pass
        if 16 <= len(st) <= 512 and " " not in st and entropy(st) > 4.6:
            high_entropy.append(st[:80])

    url_rows = []
    domains = set()
    for u in sorted(urls):
        host = (urlparse(u).hostname or "").lower()
        if not host or _benign_host(host):
            continue
        domains.add(host)
        url_rows.append({"url": u[:300], "host": host, "malicious_prob": round(classify_url(u), 3)})
    url_rows.sort(key=lambda r: -r["malicious_prob"])

    ent_ratio = len(high_entropy) / max(len(strings), 1)
    worst_url = url_rows[0]["malicious_prob"] if url_rows else 0.0
    s = 0.0
    s += worst_url * 40
    s += min(len(ips), 5) / 5 * 15
    s += min(ent_ratio * 20, 1) * 15
    s += min(len(b64), 10) / 10 * 10
    s += 20 if tg else 0
    s += min(len(upis) + len(phones), 5) / 5 * 10
    score = min(s, 100)

    return {
        "score": round(float(score), 1),
        "method": "trained URL model + entropy" if _load_url_model() else "lexical URL heuristic + entropy",
        "urls": url_rows[:100],
        "ips": sorted(ips)[:100],
        "domains": sorted(domains)[:200],
        "phones": sorted(phones)[:50],
        "upi_ids": sorted(upis)[:50],
        "emails": sorted(emails)[:50],
        "telegram_bots": sorted(tg),
        "base64_blobs": b64[:20],
        "high_entropy_count": len(high_entropy),
        "high_entropy_ratio": round(ent_ratio, 4),
        "high_entropy_samples": high_entropy[:10],
    }


from urllib.parse import urlparse as _std_urlparse


def urlparse(u):
    try:
        return _std_urlparse(u)
    except ValueError:
        return _std_urlparse("http://invalid.invalid/")
