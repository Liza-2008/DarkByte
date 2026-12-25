"""Offline tests (no emulator / LLM needed):  python -m pytest -q tests"""
from collections import Counter

from app.dynamic.sandbox import summarise
from app.dynamic.sequence_model import score_sequence
from app.features.permissions import analyse_permissions
from app.features.strings_urls import classify_url
from app.scoring.risk import compute_risk, severity
from app.visual.brand import _norm

TROJAN_EVENTS = [
    {"api": "TelephonyManager.getLine1Number", "cat": "device_id", "t": 1.0, "args": []},
    {"api": "SmsMessage.createFromPdu", "cat": "sms_intercept", "t": 10.5, "args": ["VM-BOIIND", "482913 is your OTP for BOI Mobile login."]},
    {"api": "URL.openConnection", "cat": "network", "t": 11.0, "args": ["https://api.telegram.org/bot123456789:AAxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx/sendMessage"]},
    {"api": "WindowManagerImpl.addView", "cat": "overlay", "t": 20.0, "args": ["type=2038"]},
    {"api": "AccessibilityNodeInfo.performAction", "cat": "accessibility", "t": 21.0, "args": ["16"]},
]


def test_sequence_detects_otp_theft():
    s = score_sequence(TROJAN_EVENTS)
    names = {p["pattern"] for p in s["patterns"]}
    assert "otp_exfiltration" in names and "overlay_with_accessibility" in names
    assert s["score"] > 90


def test_summarise_flags_otp_exfil():
    out = summarise(TROJAN_EVENTS, Counter(e["api"] for e in TROJAN_EVENTS), [], [], {"detached": None}, True)
    assert out["otp_read_by_app"] and out["otp_possibly_exfiltrated"]
    assert "api.telegram.org" in out["contacted_domains"]


def test_permission_combo():
    p = analyse_permissions(["android.permission.RECEIVE_SMS", "android.permission.INTERNET",
                             "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.BIND_DEVICE_ADMIN"])
    assert len(p["combos"]) >= 2 and p["score"] > 70


def test_url_and_typosquat():
    assert classify_url("https://api.telegram.org/bot1/sendMessage") > 0.7
    assert classify_url("https://www.google.com/") < 0.3
    assert _norm("com.bankoflndia.app") == _norm("com.bankofindia.app")


def test_risk_rules():
    R = {"dynamic": {"ran": True, "otp_possibly_exfiltrated": True, "sequence": {"score": 95}}}
    r = compute_risk(R)
    assert r["severity"] == "Critical" and r["rules_applied"]
    assert severity(30) == "Low" and severity(61) == "High"
