"""4.5 Visual / UI brand-impersonation check.

Signals
  * package-name typosquat (homoglyph-normalised Levenshtein vs genuine packages)
  * same package as genuine app but different signing cert  -> repackaged clone
  * brand keywords in package / app name / strings while not the genuine app
  * icon perceptual-hash similarity
  * screenshot similarity (pHash + colour histogram) vs genuine screens
  * vision LLM verdict (Claude / Gemini multimodal) when a key is configured

Reference library: reference/brands/<id>/{brand.json, icon.png, screens/*.png}
"""
import json
from pathlib import Path

import numpy as np

from ..config import settings

HOMOGLYPHS = str.maketrans({"1": "i", "l": "i", "0": "o", "5": "s", "3": "e", "4": "a", "7": "t", "8": "b",
                            "_": "", "-": ""})


def _norm(s: str) -> str:
    return (s or "").lower().translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


def _lev_ratio(a: str, b: str) -> float:
    import Levenshtein
    return Levenshtein.ratio(a, b)


def load_brands() -> list[dict]:
    out = []
    if not settings.reference_dir.exists():
        return out
    for d in sorted(settings.reference_dir.iterdir()):
        f = d / "brand.json"
        if not f.exists():
            continue
        b = json.loads(f.read_text())
        b["id"] = d.name
        b["icon"] = d / "icon.png" if (d / "icon.png").exists() else None
        b["screens"] = sorted(p for p in (d / "screens").glob("*") if p.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp"))
        out.append(b)
    return out


def _img_sig(path: Path):
    import imagehash
    from PIL import Image
    im = Image.open(path).convert("RGB")
    small = im.resize((64, 128))
    hist = np.concatenate([np.histogram(np.asarray(small)[..., c], bins=16, range=(0, 255))[0] for c in range(3)]).astype(np.float32)
    hist /= hist.sum() or 1
    return imagehash.phash(im), imagehash.dhash(im), hist


def _img_sim(a, b) -> float:
    pa, da, ha = a
    pb, db, hb = b
    hsim = 1 - (pa - pb) / 64
    dsim = 1 - (da - db) / 64
    csim = float(np.minimum(ha, hb).sum())
    return max(0.0, 0.4 * hsim + 0.2 * dsim + 0.4 * csim)


def _side_by_side(left: Path, right: Path, out: Path, title_l="Suspect", title_r="Genuine"):
    from PIL import Image, ImageDraw
    L, Rr = Image.open(left).convert("RGB"), Image.open(right).convert("RGB")
    h = 800
    L = L.resize((int(L.width * h / L.height), h))
    Rr = Rr.resize((int(Rr.width * h / Rr.height), h))
    canvas = Image.new("RGB", (L.width + Rr.width + 30, h + 40), "white")
    canvas.paste(L, (0, 40))
    canvas.paste(Rr, (L.width + 30, 40))
    d = ImageDraw.Draw(canvas)
    d.text((10, 12), title_l, fill="red")
    d.text((L.width + 40, 12), title_r, fill="green")
    canvas.save(out)


def analyse_brand(apk: dict, screenshots: list[dict], ctx: dict, art: Path) -> dict:
    brands = load_brands()
    pkg = apk["package"]
    name = (apk.get("app_name") or "").lower()
    certs = {c["sha256"] for c in apk.get("certificates", [])}
    strings_blob = " ".join(s.lower() for s in ctx["strings"][:200000] if isinstance(s, str) and len(s) < 200)

    suspect_screens = [art / s["file"] for s in screenshots if s.get("in_app", True)] or [art / s["file"] for s in screenshots]
    suspect_screens = [p for p in suspect_screens if p.exists()]
    icon = ctx.get("icon_path")
    suspect_icon = icon if icon and Path(icon).exists() and Path(icon).suffix in (".png", ".jpg", ".webp") else None
    sus_sigs = [(p, _img_sig(p)) for p in suspect_screens]
    icon_sig = _img_sig(suspect_icon) if suspect_icon else None

    results = []
    for b in brands:
        r = {"brand": b["name"], "id": b["id"], "signals": []}
        genuine_pkgs = b.get("packages", [])
        is_genuine_pkg = pkg in genuine_pkgs
        cert_ok = bool(certs & set(b.get("cert_sha256", [])))

        # typosquat
        best_ratio, closest = 0.0, None
        for gp in genuine_pkgs:
            ratio = _lev_ratio(_norm(pkg), _norm(gp))
            if ratio > best_ratio:
                best_ratio, closest = ratio, gp
        typosquat = (not is_genuine_pkg) and best_ratio >= 0.85
        if typosquat:
            r["signals"].append(f"package '{pkg}' looks like genuine '{closest}' (similarity {best_ratio:.2f})")
        repackaged = is_genuine_pkg and b.get("cert_sha256") and not cert_ok
        if repackaged:
            r["signals"].append("uses the genuine package name but is signed with a DIFFERENT certificate (repackaged clone)")
        if is_genuine_pkg and cert_ok:
            r["signals"].append("genuine package and genuine signing certificate")

        kw_pkg = any(k.replace(" ", "") in _norm(pkg) for k in b.get("keywords", []) if len(k) > 3)
        kw_name = any(k in name for k in b.get("keywords", []))
        name_sim = max((_lev_ratio(name, n.lower()) for n in b.get("app_names", [])), default=0.0)
        kw_strings = sum(strings_blob.count(k) for k in b.get("keywords", []) if len(k) > 3)
        if kw_name or name_sim > 0.8:
            r["signals"].append(f"app name '{apk.get('app_name')}' matches brand")
        if kw_pkg:
            r["signals"].append("brand keyword inside package name")

        icon_s = 0.0
        if icon_sig and b.get("icon"):
            icon_s = _img_sim(icon_sig, _img_sig(b["icon"]))
            if icon_s > 0.75:
                r["signals"].append(f"icon visually similar ({icon_s:.2f})")

        screen_s, pair = 0.0, None
        for p, sg in sus_sigs:
            for rp in b["screens"]:
                s = _img_sim(sg, _img_sig(rp))
                if s > screen_s:
                    screen_s, pair = s, (p, rp)
        if screen_s > 0.7:
            r["signals"].append(f"screen layout/colours similar ({screen_s:.2f})")

        if is_genuine_pkg and cert_ok:
            score = 0.0
        else:
            score = 0.0
            score = max(score, 95 if repackaged else 0)
            score = max(score, best_ratio * 90 if typosquat else 0)
            claim = 0.35 * (kw_name or name_sim > 0.8) + 0.25 * kw_pkg + 0.1 * min(kw_strings / 10, 1)
            visual = max(icon_s, screen_s)
            score = max(score, 100 * min(1.0, claim + (visual - 0.5) * 1.2 if visual > 0.5 else claim))
        r.update({"score": round(float(score), 1), "typosquat": typosquat, "closest_genuine_package": closest,
                  "package_similarity": round(best_ratio, 3), "icon_similarity": round(icon_s, 3),
                  "screen_similarity": round(screen_s, 3), "repackaged": bool(repackaged),
                  "_pair": pair, "_brand": b})
        results.append(r)

    results.sort(key=lambda x: -x["score"])
    top = results[0] if results else None
    out = {"score": 0.0, "method": "no reference brands configured", "target_brand": None,
           "candidates": [], "comparison_image": None, "llm": None,
           "screens_analysed": len(suspect_screens)}
    if not top:
        return out

    comp = None
    if top["_pair"]:
        comp = "brand_comparison.png"
        _side_by_side(top["_pair"][0], top["_pair"][1], art / comp, "Suspect app", top["brand"] + " (genuine)")
    elif suspect_icon and top["_brand"].get("icon"):
        comp = "brand_comparison.png"
        _side_by_side(suspect_icon, top["_brand"]["icon"], art / comp, "Suspect icon", top["brand"] + " icon")

    score = top["score"]
    method = "package/name/icon/screen similarity vs reference library"

    # vision LLM refinement
    llm = None
    if top["score"] >= 20 and suspect_screens:
        from ..genai.llm import vision_brand_check
        refs = top["_brand"]["screens"][:2] + ([top["_brand"]["icon"]] if top["_brand"].get("icon") else [])
        llm = vision_brand_check(suspect_screens[:3] + ([suspect_icon] if suspect_icon else []), refs,
                                 pkg, apk.get("app_name"), top["_brand"])
        if llm and isinstance(llm.get("visual_similarity"), (int, float)):
            score = 0.5 * score + 0.5 * float(llm["visual_similarity"])
            if llm.get("typosquat_flag") or llm.get("verdict") == "impersonation":
                score = max(score, 75)
            method += " + vision LLM"

    for r in results:
        r.pop("_pair", None)
        r.pop("_brand", None)
    out.update({"score": round(float(score), 1), "method": method, "target_brand": top["brand"] if score >= 25 else None,
                "candidates": results[:5], "comparison_image": comp, "llm": llm})
    return out
