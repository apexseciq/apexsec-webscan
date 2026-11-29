"""Orchestration: checks -> bilingual findings -> score -> optional fix pack."""
from __future__ import annotations

from urllib.parse import urlparse

from .catalog import CATALOG, HEADER_FIX
from .checks import Blocked, make_token, run_checks, verify_ownership

SEV_W = {"high": 20, "medium": 9, "low": 3}
CONF_W = {"high": 1.0, "medium": 0.6, "low": 0.3}
SEV_ORDER = {"high": 0, "medium": 1, "low": 2}


class _Safe(dict):
    def __missing__(self, k):
        return "{" + k + "}"


def _fmt(s, params):
    try:
        return s.format_map(_Safe(params))
    except Exception:
        return s


def grade(score):
    return "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"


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
    p = f["params"]
    item = {
        "id": f["id"], "severity": c["sev"], "confidence": f["confidence"],
        "evidence": f["evidence"], "ref": c["ref"],
        "title": {l: _fmt(c["title"][l], p) for l in ("ar", "en")},
        "detail": {l: _fmt(c["detail"][l], p) for l in ("ar", "en")},
    }
    if mode == "fix":
        snippets = dict(c["snippets"])
        if f["id"] in HEADER_FIX:
            h, v = HEADER_FIX[f["id"]]
            snippets.setdefault("nginx", f'add_header {h} "{v}" always;')
            snippets.setdefault("apache", f'Header always set {h} "{v}"')
            snippets.setdefault("express", f"res.setHeader('{h}', \"{v}\");")
            snippets.setdefault("flask", f"resp.headers['{h}'] = \"{v}\"")
        item["fix"] = {l: _fmt(c["fix"][l], p) for l in ("ar", "en")}
        item["snippets"] = snippets
    return item


def start_verification(url):
    host = urlparse(url).hostname or ""
    return {"host": host, "token": make_token(host),
            "file": "/.well-known/apexsec-verify.txt",
            "meta": f'<meta name="apexsec-verify" content="{make_token(host)}">'}


def check_verification(url):
    return verify_ownership(url)


def run_scan(url: str, mode: str = "detect", want_deep: bool = False) -> dict:
    deep = bool(want_deep and verify_ownership(url))
    try:
        raw, meta = run_checks(url, deep)
    except Blocked as e:
        return {"ok": False, "error": f"blocked: {e}"}
    except Exception as e:
        return {"ok": False, "error": f"could not reach target: {str(e)[:140]}"}

    items = [i for i in (render(f, mode) for f in raw) if i]
    items.sort(key=lambda i: (SEV_ORDER[i["severity"]], -CONF_W[i["confidence"]]))
    penalty = sum(SEV_W[i["severity"]] * CONF_W[i["confidence"]] for i in items)
    score = max(0, round(100 - penalty))
    counts = {s: sum(1 for i in items if i["severity"] == s) for s in SEV_W}
    meta.update(deep=deep, deep_requested=bool(want_deep))
    return {"ok": True, "mode": mode, "target": meta["final_url"], "score": score, "grade": grade(score),
            "counts": counts, "findings": items, "meta": meta,
            "fixpack": build_fix_pack(raw) if mode == "fix" else None}
