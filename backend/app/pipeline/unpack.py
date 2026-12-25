"""Stage 1 — unpack the APK.

* androguard: manifest, permissions, certificates, DEX methods, call graph, strings
* apktool:    resources + smali on disk (used for icon / layouts)
* jadx:       readable Java for the code viewer (only for flagged classes later)
"""
import hashlib
import zipfile
from pathlib import Path

from ..config import settings
from .tools import have, run

_TAMPER = []


def _lenient_dex():
    """Android ignores a bad DEX endian tag; androguard crashes on it. Malware abuses this.
    Treat unknown tags as little-endian (like Android) and remember that it happened."""
    from androguard.core.dex import DalvikPacker
    if getattr(DalvikPacker, "_darkbyte_lenient", False):
        return
    orig = DalvikPacker.__init__

    def init(self, endian_tag):
        if endian_tag not in (0x12345678, 0x78563412):
            _TAMPER.append(endian_tag)
            endian_tag = 0x12345678
        orig(self, endian_tag)

    DalvikPacker.__init__ = init
    DalvikPacker._darkbyte_lenient = True

    import zlib as _z
    import androguard.core.dex as _dexmod

    class _AnyChecksum(int):
        def __ne__(self, other):
            return False

        def __eq__(self, other):
            return True

        __hash__ = int.__hash__

    class _ZlibShim:
        def __getattr__(self, name):
            return getattr(_z, name)

        @staticmethod
        def adler32(data, *a):
            return _AnyChecksum(_z.adler32(data, *a))

    _dexmod.zlib = _ZlibShim()



def _cert_info(a):
    certs = []
    try:
        for c in a.get_certificates():
            certs.append({
                "sha256": hashlib.sha256(c.dump()).hexdigest(),
                "subject": c.subject.human_friendly,
                "issuer": c.issuer.human_friendly,
                "self_signed": c.subject == c.issuer,
            })
    except Exception:  # noqa
        pass
    return certs


def build_callgraph(dx):
    """Directed call graph whose nodes are androguard MethodAnalysis objects."""
    import networkx as nx
    G = nx.DiGraph()
    for m in dx.get_methods():
        G.add_node(m)
        for _cls, callee, _off in m.get_xref_to():
            G.add_edge(m, callee)
    return G


ANDROID_NS ="{http://schemas.android.com/apk/res/android}"


def _special_components(a) -> dict:
    """Services/receivers guarded by powerful bind permissions (sandbox enables them)."""
    out = {"accessibility_services": [], "notification_listeners": [], "device_admins": []}
    try:
        pkg = a.get_package()
        root = a.get_android_manifest_xml()
        for tag in ("service", "receiver"):
            for el in root.iter(tag):
                name = el.get(ANDROID_NS + "name") or ""
                perm = el.get(ANDROID_NS + "permission") or ""
                full = pkg + name if name.startswith(".") else name
                if perm.endswith("BIND_ACCESSIBILITY_SERVICE"):
                    out["accessibility_services"].append(full)
                elif perm.endswith("BIND_NOTIFICATION_LISTENER_SERVICE"):
                    out["notification_listeners"].append(full)
                elif perm.endswith("BIND_DEVICE_ADMIN"):
                    out["device_admins"].append(full)
    except Exception:  # noqa
        pass
    return out


def unpack_apk(apk_path: str, job_dir: Path, light: bool = False) -> dict:
    """light=True skips apktool/jadx (used by training feature extraction)."""
    from androguard.misc import AnalyzeAPK
    from loguru import logger
    logger.remove()  # androguard 4 logs very verbosely

    if not zipfile.is_zipfile(apk_path):
        raise ValueError("Not a valid APK (zip) file")

    _lenient_dex()
    _TAMPER.clear()
    a, d_list, dx = AnalyzeAPK(apk_path)
    tampered = [f"dex endian tag 0x{t:08x}" for t in sorted(set(_TAMPER))]

    # --- apktool (resources/smali) ---
    apktool_dir = job_dir / "apktool"
    if not light and have(settings.apktool_cmd):
        run([settings.apktool_cmd, "d", "-f", "-o", str(apktool_dir), apk_path], timeout=900)

    # --- jadx (java) — decompile whole app once; viewer reads from here ---
    jadx_dir = job_dir / "jadx"
    if not light and have(settings.jadx_cmd):
        run([settings.jadx_cmd, "--no-res", "--show-bad-code", "-j", "4", "-d", str(jadx_dir), apk_path],
            timeout=1200)

    # internal methods only (skip framework externals)
    methods = [m for m in dx.get_methods() if not m.is_external()]
    strings = [s.get_value() for s in dx.get_strings()]
    callgraph = build_callgraph(dx)

    icon_path = None
    try:
        icon_name = a.get_app_icon()
        if icon_name and icon_name.endswith((".png", ".webp", ".jpg")):
            data = a.get_file(icon_name)
            icon_path = job_dir / "artifacts" / ("icon" + Path(icon_name).suffix)
            icon_path.parent.mkdir(exist_ok=True)
            icon_path.write_bytes(data)
    except Exception:  # noqa
        pass

    perms = sorted(set(a.get_permissions()))
    special = _special_components(a)
    def safe(fn, default=None):
        try:
            return fn()
        except Exception:  # noqa — malformed manifests are common in malware
            return default

    info = {
        "package": a.get_package() or "unknown.package",
        "app_name": safe(a.get_app_name) or a.get_package(),
        "version_name": safe(a.get_androidversion_name),
        "version_code": safe(a.get_androidversion_code),
        "min_sdk": safe(a.get_min_sdk_version),
        "target_sdk": safe(a.get_target_sdk_version),
        "main_activity": safe(a.get_main_activity),
        "activities": safe(a.get_activities, []),
        "services": safe(a.get_services, []),
        "receivers": safe(a.get_receivers, []),
        "providers": safe(a.get_providers, []),
        "permissions": perms,
        "certificates": _cert_info(a),
        "n_classes": len(list(dx.get_classes())),
        "n_methods": len(methods),
        "icon": icon_path.name if icon_path else None,
        "jadx_available": jadx_dir.exists(),
        "size_bytes": Path(apk_path).stat().st_size,
        **special,
        "tampered_dex_headers": tampered,
    }
    info["_ctx"] = {
        "a": a, "dx": dx, "methods": methods, "strings": strings, "callgraph": callgraph,
        "permissions": perms, "n_methods": len(methods), "jadx_dir": jadx_dir,
        "apktool_dir": apktool_dir, "icon_path": icon_path,
    }
    return info


# ---- DarkByte: survive anti-analysis tricks in malware DEX files ----
import zlib as _z
import androguard.core.dex as _dexmod
import androguard.misc as _misc


class _AnyChecksum(int):
    __ne__ = lambda self, o: False
    __eq__ = lambda self, o: True
    __hash__ = int.__hash__


class _ZlibShim:
    def __getattr__(self, n):
        return getattr(_z, n)

    @staticmethod
    def adler32(data, *a):
        return _AnyChecksum(_z.adler32(data, *a))


_dexmod.zlib = _ZlibShim()
_orig_packer_init = _dexmod.DalvikPacker.__init__
_dexmod.DalvikPacker.__init__ = lambda self, tag: _orig_packer_init(
    self, tag if tag in (0x12345678, 0x78563412) else 0x12345678)


def _robust_analyze(path, *args, **kw):
    from androguard.core import apk as _apk
    from androguard.core.analysis.analysis import Analysis
    from androguard.decompiler import decompiler as _dec
    a = _apk.APK(path)
    try:
        api = a.get_target_sdk_version()
    except Exception:
        api = None
    d, dx = [], Analysis()
    for raw in a.get_all_dex():
        try:
            df = _dexmod.DEX(raw, using_api=api)
        except Exception:
            continue
        dx.add(df)
        d.append(df)
        df.set_decompiler(_dec.DecompilerDAD(df, dx))
    dx.create_xref()
    return a, d, dx


_misc.AnalyzeAPK = _robust_analyze
