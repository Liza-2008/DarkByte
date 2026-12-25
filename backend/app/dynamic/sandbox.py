"""Stage 4 — dynamic analysis on an Android emulator with Frida.

Flow: install (-g grants runtime perms) -> enable its accessibility /
notification-listener / device-admin components (so trojans that wait for
these actually show their behaviour) -> spawn under Frida with hooks ->
screenshots at key moments -> inject a fake OTP SMS -> monkey UI exercise
-> collect events -> uninstall.

ONLY use a dedicated emulator. Never a personal phone.
"""
import io
import subprocess
import threading
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

from ..config import settings
from ..pipeline.tools import adb, sandbox_ready

HOOKS_JS = Path(__file__).with_name("frida_hooks.js").read_text()
PER_API_CAP = 150
TOTAL_CAP = 6000
FAKE_SMS_FROM = "VM-BOIIND"
FAKE_SMS_BODY = "482913 is your OTP for BOI Mobile login. Do not share it with anyone."

CAT_DESC = {
    "sms_send": "Sent an SMS", "sms_intercept": "Read an incoming SMS (possible OTP interception)",
    "content_query": "Queried a content provider", "device_id": "Read device / SIM identifiers",
    "network": "Opened a network connection", "dns": "Resolved a domain", "webview": "Loaded a URL in WebView",
    "webview_bridge": "Exposed Java to JavaScript in WebView", "ssl_bypass": "Disabled hostname verification",
    "ssl_trust": "Initialised custom SSL trust", "accessibility": "Used Accessibility to read/act on screen",
    "overlay": "Drew a window over other apps", "device_admin": "Used Device Admin APIs",
    "hide_icon": "Changed component state (icon hiding)", "app_enum": "Listed installed apps",
    "dynamic_code": "Loaded code at runtime", "install_pkg": "Tried to install another package",
    "shell_exec": "Executed a shell command", "reflection": "Called a method via reflection",
    "file_write": "Wrote a file", "file_delete": "Deleted a file", "crypto": "Encrypted/decrypted data",
    "clipboard": "Read the clipboard", "call": "Placed a phone call", "audio": "Started audio recording",
    "camera": "Opened the camera", "location": "Read location", "screen_capture": "Started screen capture",
    "intent": "Started an activity / intent", "receiver": "Registered a broadcast receiver",
}
NOISY = {"reflection", "file_write", "crypto", "intent", "content_query", "receiver"}


def _foreground() -> str:
    out = adb("shell", "dumpsys activity activities | grep -E 'mResumedActivity|topResumedActivity'", timeout=10).stdout
    for tok in out.split():
        if "/" in tok and "." in tok:
            return tok.rstrip("}")
    return ""


def _screenshot(art: Path, idx: int, t: float, pkg: str, shots: list, hashes: list, label: str):
    try:
        import imagehash
        from PIL import Image
        png = adb("exec-out", "screencap", "-p", binary=True, timeout=20)
        if not png or len(png) < 1000:
            return
        img = Image.open(io.BytesIO(png)).convert("RGB")
        h = imagehash.phash(img)
        if any(h - o < 6 for o in hashes):
            return
        fg = _foreground()
        hashes.append(h)
        name = f"screen_{idx:02d}.png"
        img.thumbnail((720, 1600))
        img.save(art / name)
        shots.append({"file": name, "t": round(t, 1), "activity": fg, "in_app": pkg in fg, "label": label})
    except Exception as e:  # noqa
        print("screenshot failed:", e)


def _enable_special_components(apk_info: dict) -> list[str]:
    pkg = apk_info["package"]
    done = []
    acc = apk_info.get("accessibility_services") or []
    if acc:
        comps = ":".join(f"{pkg}/{c}" for c in acc)
        adb("shell", f"settings put secure enabled_accessibility_services {comps}")
        adb("shell", "settings put secure accessibility_enabled 1")
        done.append("accessibility:" + ",".join(acc))
    for nl in apk_info.get("notification_listeners") or []:
        adb("shell", f"cmd notification allow_listener {pkg}/{nl}")
        done.append("notification_listener:" + nl)
    for da in (apk_info.get("device_admins") or [])[:1]:
        adb("shell", f"dpm set-active-admin {pkg}/{da}")
        done.append("device_admin:" + da)
    for op in ("SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "GET_USAGE_STATS"):
        adb("shell", f"appops set {pkg} {op} allow")
    return done


def run_sandbox(apk_path: str, package: str, art: Path, apk_info: dict | None = None) -> dict:
    ok, why = sandbox_ready()
    if not ok:
        return {"ran": False, "reason": why, "events": [], "screenshots": []}
    import frida

    apk_info = apk_info or {"package": package}
    def _pkgs():
        out = adb("shell", "pm list packages -3", timeout=30).stdout
        return {l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("package:")}
    before = _pkgs()
    inst = adb("install", "-r", "-g", "-t", apk_path, timeout=240)
    if "Success" not in (inst.stdout + inst.stderr):
        return {"ran": False, "reason": "install failed: " + (inst.stdout + inst.stderr)[-300:],
                "events": [], "screenshots": []}

    new = sorted(_pkgs() - before)
    if new and package not in new:
        package = new[0]
        apk_info["package"] = package
    enabled = _enable_special_components(apk_info)

    events, per_api, lock = [], Counter(), threading.Lock()
    status = {"ready": False, "detached": None}

    def on_message(msg, _data):
        if msg.get("type") != "send":
            return
        p = msg.get("payload") or {}
        if p.get("type") == "ready":
            status["ready"] = True
            return
        if p.get("type") != "api":
            return
        with lock:
            if per_api[p["api"]] >= PER_API_CAP or len(events) >= TOTAL_CAP:
                per_api[p["api"]] += 1
                return
            per_api[p["api"]] += 1
            events.append(p)

    try:
        try:
            device = frida.get_device(settings.sandbox_device, timeout=10)
        except Exception:  # noqa
            device = frida.get_usb_device(timeout=10)
        pid = device.spawn([package])
        session = device.attach(pid)
        session.on("detached", lambda reason, *_: status.__setitem__("detached", str(reason)))
        script = session.create_script(HOOKS_JS)
        script.on("message", on_message)
        script.load()
        device.resume(pid)
    except Exception as e:  # noqa
        adb("uninstall", package, timeout=60)
        return {"ran": False, "reason": f"frida spawn failed: {e}", "events": [], "screenshots": []}

    shots, hashes = [], []
    t0 = time.time()
    plan = [(3, "splash"), (8, "first screen"), (14, "after wait")]
    monkey = None
    sms_sent = False
    idx = 0
    try:
        while (el := time.time() - t0) < settings.sandbox_duration:
            if plan and el >= plan[0][0]:
                _, label = plan.pop(0)
                _screenshot(art, idx, el, package, shots, hashes, label); idx += 1
            if not sms_sent and el >= 10:
                adb("emu", "sms", "send", FAKE_SMS_FROM, FAKE_SMS_BODY, timeout=10)
                sms_sent = True
            if monkey is None and el >= 16:
                monkey = subprocess.Popen(
                    [settings.adb_cmd, "-s", settings.sandbox_device, "shell", "monkey", "-p", package,
                     "--throttle", "400", "--pct-syskeys", "0", "--ignore-crashes", "--ignore-timeouts",
                     str(settings.sandbox_monkey_events)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if el >= 20 and int(el) % 12 == 0 and len(shots) < 10:
                _screenshot(art, idx, el, package, shots, hashes, "exploration"); idx += 1
                time.sleep(1)
            time.sleep(0.5)
    finally:
        if monkey and monkey.poll() is None:
            monkey.kill()
        try:
            script.unload()
            session.detach()
        except Exception:  # noqa
            pass
        adb("shell", "am", "force-stop", package)
        adb("shell", "settings delete secure enabled_accessibility_services")
        adb("uninstall", package, timeout=90)

    return summarise(events, per_api, shots, enabled, status, sms_sent)


def summarise(events, per_api, shots, enabled, status, sms_sent) -> dict:
    cats = Counter(e["cat"] for e in events)
    domains, urls = set(), set()
    for e in events:
        if e["cat"] in ("network", "dns", "webview") and e.get("args"):
            a = e["args"][0]
            if "://" in a:
                urls.add(a)
                h = urlparse(a).hostname
                if h:
                    domains.add(h)
            elif a and "." in a and " " not in a and "/" not in a:
                domains.add(a.split(":")[0].strip("/"))

    otp_read = any(e["cat"] == "sms_intercept" and any("482913" in x for x in e.get("args", [])) for e in events)
    otp_leaked = otp_read and any(e["cat"] in ("network", "sms_send") and e["t"] > min(
        (x["t"] for x in events if x["cat"] == "sms_intercept"), default=1e9) for e in events)

    timeline, seen = [], set()
    for e in sorted(events, key=lambda x: x["t"]):
        key = (e["cat"], (e.get("args") or [""])[0][:60] if e["cat"] in ("network", "dns", "sms_send") else "")
        if key in seen or (e["cat"] in NOISY and e["cat"] in {k[0] for k in seen}):
            continue
        seen.add(key)
        timeline.append({"t": e["t"], "category": e["cat"], "api": e["api"],
                         "detail": ", ".join(a for a in e.get("args", []) if a)[:200],
                         "description": CAT_DESC.get(e["cat"], e["cat"]),
                         "suspicious": e["cat"] not in NOISY})
        if len(timeline) >= 80:
            break

    return {
        "ran": True,
        "events": events,
        "event_count": len(events),
        "api_counts": dict(per_api.most_common(40)),
        "category_counts": dict(cats),
        "contacted_domains": sorted(domains)[:100],
        "contacted_urls": sorted(urls)[:100],
        "otp_sms_injected": sms_sent,
        "otp_read_by_app": otp_read,
        "otp_possibly_exfiltrated": otp_leaked,
        "special_components_enabled": enabled,
        "screenshots": shots,
        "timeline": timeline,
        "process_detached": status["detached"],
    }
