"""Orchestration + scoring algorithm.

Scoring model
-------------
Each finding has a CVSS-style base score (0-10) from the catalog. Its probability
weight is   w = (cvss / 10) * K * confidence   (K = 0.60
DISCOUNT = (1.0, 0.5, 0.3)          # worst finding counts fully, later ones progressively less).
Findings are combined as independent risks:   R = 1 - Π(1 - w_i)
and   score = round(100 * (1 - R)).
This is bounded in [0,100], never "zeroes out" from many small issues, and a single
critical flaw (e.g. exposed .env) already drops the score sharply.
Severity is derived from CVSS: >=9 critical, >=7 high, >=4 medium, else low.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from threading import BoundedSemaphore
from urllib.parse import urlparse

from .catalog import CATALOG, HEADER_FIX, META
from .checks import Blocked, make_token, run_checks, verify_detail, verify_ownership

K = 0.60
DISCOUNT = (1.0, 0.5, 0.3)          # worst finding counts fully, later ones progressively less
CONF_W = {"high": 1.0, "medium": 0.6, "low": 0.3}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
EFFORT = {1: "easy", 2: "medium", 3: "hard"}
_SLOTS = BoundedSemaphore(4)          # protect small hosts from overload
_CACHE: dict = {}                     # (url, mode, deep) -> (ts, result)
CACHE_TTL = 600


class _Safe(dict):
    def __missing__(self, k):
        return "{" + k + "}"


def _fmt(s, params):
    try:
        return s.format_map(_Safe(params))
    except Exception:
        return s


def _iso(s, params):
    """Format text for display with bidi-isolated parameters (fixes mixed Arabic/Latin order)."""
    return _fmt(s, {k: "\u2068" + str(v) + "\u2069" for k, v in params.items()})


def severity_of(cvss: float) -> str:
    return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"


def combine_f(weights) -> float:
    keep = 1.0
    for rank, w in enumerate(sorted(weights, reverse=True)):
        keep *= 1.0 - min(w * DISCOUNT[min(rank, len(DISCOUNT) - 1)], 0.95)
    return 100 * keep


def combine(weights) -> int:
    return round(combine_f(weights))


def weight(cvss: float, confidence: str) -> float:
    return (cvss / 10.0) * K * CONF_W[confidence]


def grade(score):
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"


def risk_level(score, items):
    if any(i["severity"] == "critical" for i in items) or score < 35:
        return "critical"
    if any(i["severity"] == "high" for i in items) or score < 60:
        return "high"
    if score < 85:
        return "moderate"
    return "low"


def build_fix_pack(findings):
    rows = []
    for f in findings:
        if f["id"] in HEADER_FIX and HEADER_FIX[f["id"]] not in rows:
            rows.append(HEADER_FIX[f["id"]])
    if not rows:
        return None
    return {
        "nginx": "\n".join(f'add_header {h} "{v}" always;' for h, v in rows),
        "apache": "\n".join(f'Header always set {h} "{v}"' for h, v in rows),
        "express": "// npm i helmet\nconst helmet = require('helmet');\napp.use(helmet());\n// or manually:\n"
                   + "\n".join(f"res.setHeader('{h}', \"{v}\");" for h, v in rows),
        "flask": "@app.after_request\ndef sec(resp):\n"
                 + "\n".join(f"    resp.headers['{h}'] = \"{v}\"" for h, v in rows) + "\n    return resp",
    }


def render(f, mode):
    c = CATALOG.get(f["id"])
    if not c:
        return None
    cvss, cwe, cat, effort = META.get(f["id"], (3.0, None, "config", 2))
    p = f["params"]
    if f["id"] == "cookie-flags":
        cvss = 5.0 if p.get("sensitive") else 2.5
    item = {
        "id": f["id"], "severity": severity_of(cvss), "cvss": cvss, "cwe": cwe, "category": cat,
        "effort": EFFORT[effort], "confidence": f["confidence"], "evidence": f["evidence"], "ref": c["ref"],
        "title": {l: _iso(c["title"][l], p) for l in ("ar", "en")},
        "detail": {l: _iso(c["detail"][l], p) for l in ("ar", "en")},
        "_w": weight(cvss, f["confidence"]),
    }
    if mode == "fix":
        snippets = {k: _fmt(v, p) for k, v in c["snippets"].items()}
        if f["id"] in HEADER_FIX:
            h, v = HEADER_FIX[f["id"]]
            snippets.setdefault("nginx", f'add_header {h} "{v}" always;')
            snippets.setdefault("apache", f'Header always set {h} "{v}"')
            snippets.setdefault("express", f"res.setHeader('{h}', \"{v}\");")
            snippets.setdefault("flask", f"resp.headers['{h}'] = \"{v}\"")
        item["fix"] = {l: _iso(c["fix"][l], p) for l in ("ar", "en")}
        item["snippets"] = snippets
    return item


# Rating ceilings (like SSL Labs): one serious, well-evidenced problem caps the grade
# no matter how many small things are right.
CAP_CRITICAL, CAP_HIGH = 45.0, 74.0


def capped_f(items) -> float:
    base = combine_f([i["_w"] for i in items])
    if any(i["severity"] == "critical" and i["confidence"] != "low" for i in items):
        base = min(base, CAP_CRITICAL)
    elif any(i["severity"] == "high" and i["confidence"] != "low" for i in items):
        base = min(base, CAP_HIGH)
    return base


def analyse(items):
    """score, categories and the prioritised fix roadmap from rendered findings."""
    weights = [i["_w"] for i in items]
    base = capped_f(items)
    score = round(base)
    cats = {}
    for cat in sorted({i["category"] for i in items}):
        ws = [i["_w"] for i in items if i["category"] == cat]
        cats[cat] = {"score": combine(ws), "count": len(ws)}
    road = []
    for idx, i in enumerate(items):
        gain = round(capped_f(items[:idx] + items[idx + 1:]) - base)
        road.append({"id": i["id"], "gain": gain, "effort": i["effort"], "severity": i["severity"],
                     "title": i["title"], "_prio": gain / {"easy": 1, "medium": 1.8, "hard": 3}[i["effort"]]})
    road.sort(key=lambda r: -r["_prio"])
    top = road[:5]
    top_ids = {r["id"] for r in top[:3]}
    after3 = round(capped_f([i for i in items if i["id"] not in top_ids]))
    for r in road:
        r.pop("_prio")
    return score, cats, top, after3


def start_verification(url):
    host = urlparse(url).hostname or ""
    return {"host": host, "token": make_token(host),
            "file": "/.well-known/apexsec-verify.txt",
            "meta": f'<meta name="apexsec-verify" content="{make_token(host)}">'}


def check_verification(url):
    return verify_detail(url)


def run_scan(url: str, mode: str = "detect", want_deep: bool = False) -> dict:
    deep = bool(want_deep and verify_ownership(url))
    key = (url, mode, deep)
    hit = _CACHE.get(key)
    if hit and time.time() - hit[0] < CACHE_TTL:
        return {**hit[1], "cached": True}
    if not _SLOTS.acquire(timeout=20):
        return {"ok": False, "error": "busy"}
    try:
        try:
            raw, meta = run_checks(url, deep)
        except Blocked as e:
            return {"ok": False, "error": "blocked", "detail": str(e)[:140]}
        except Exception as e:
            return {"ok": False, "error": "unreachable", "detail": str(e)[:140]}
    finally:
        _SLOTS.release()

    if meta.get("status", 200) >= 400:      # an error/blocked page says little about the real site's headers
        for f in raw:
            if f["id"] in HEADER_FIX and f["confidence"] == "high":
                f["confidence"] = "medium"
    items = [i for i in (render(f, mode) for f in raw) if i]
    items.sort(key=lambda i: (SEV_ORDER[i["severity"]], -i["cvss"], -CONF_W[i["confidence"]]))
    score, cats, roadmap, after3 = analyse(items)
    for i in items:
        i.pop("_w", None)
    counts = {s: sum(1 for i in items if i["severity"] == s) for s in SEV_ORDER}
    meta.update(deep=deep, deep_requested=bool(want_deep))
    res = {"ok": True, "mode": mode, "target": meta["final_url"], "score": score, "grade": grade(score),
           "risk": risk_level(score, items), "counts": counts, "categories": cats, "roadmap": roadmap,
           "score_after_top3": after3, "findings": items, "meta": meta,
           "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "fixpack": build_fix_pack(raw) if mode == "fix" else None}
    if len(_CACHE) > 200:
        _CACHE.clear()
    _CACHE[key] = (time.time(), res)
    return res
