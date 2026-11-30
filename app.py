"""ApexSec WebScan — web security scanner with detection + remediation."""
from __future__ import annotations

import os
import re
import time
from collections import defaultdict

from flask import Flask, jsonify, render_template, request

from scanner.catalog import META
from scanner.engine import check_verification, run_scan, start_verification
from scanner.ssrf import is_safe_url

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024        # API bodies are tiny; reject anything larger
app.config["JSON_SORT_KEYS"] = False
if not os.environ.get("SECRET_KEY"):
    app.logger.warning("SECRET_KEY not set: verification tokens change on every restart")

_RATE = defaultdict(list)


def _rate_ok(ip, limit=12, window=60):
    now = time.time()
    if len(_RATE) > 5000:                       # bound memory: drop idle clients
        for k in [k for k, v in _RATE.items() if not v or now - v[-1] > window]:
            _RATE.pop(k, None)
    hits = [t for t in _RATE[ip] if now - t < window]
    if len(hits) >= limit:
        _RATE[ip] = hits
        return False
    hits.append(now)
    _RATE[ip] = hits
    return True


def _client_ip():
    """Rightmost public address in X-Forwarded-For (the leftmost entries are client-controlled)."""
    import ipaddress
    for part in reversed((request.headers.get("X-Forwarded-For") or "").split(",")):
        part = part.strip()
        try:
            a = ipaddress.ip_address(part)
        except ValueError:
            continue
        if not (a.is_private or a.is_loopback or a.is_link_local):
            return part
    return request.remote_addr or "?"


_BAD_URL = re.compile(r"[\s\x00-\x1f\x7f<>\"'`\\]")


def _norm(url):
    url = (url or "").strip() if isinstance(url, str) else ""
    if not url or len(url) > 2048 or _BAD_URL.search(url):
        return ""
    low = url.lower()
    if not low.startswith(("http://", "https://")):
        # reject other schemes (ftp://, javascript:, data:, mailto: ...) but allow host:port
        if re.match(r"^[a-z][a-z0-9+.\-]*:(//|(?!\d))", low):
            return ""
        url = "https://" + url
    if not re.sub(r"^https?://", "", url, flags=re.I).strip("/"):
        return ""
    return url


@app.after_request
def secure(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"
    resp.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
        "font-src https://fonts.gstatic.com; img-src 'self' data:; script-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    resp.headers.pop("Server", None)
    if request.is_secure or request.headers.get("X-Forwarded-Proto") == "https":
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


def _own_token():
    from scanner.checks import make_token
    host = (request.host or "").split(":")[0].lower()
    return make_token(host)


@app.route("/")
def index():
    # This site proves its own ownership, so the deep scan can be tried on it.
    from scanner.catalog import CATALOG
    cc = {}
    for v in META.values():
        cc[v[2]] = cc.get(v[2], 0) + 1
    cats = sorted(cc.items(), key=lambda kv: -kv[1])
    return render_template("index.html", verify_token=_own_token(), n_checks=len(CATALOG), cat_counts=cats,
                           cat_max=max(cc.values()))


@app.route("/.well-known/apexsec-verify.txt")
def own_verify_file():
    return _own_token(), 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/favicon.ico")
def favicon():
    return app.send_static_file("favicon.svg")


@app.route("/robots.txt")
def robots():
    return "User-agent: *\nAllow: /\nDisallow: /api/\n", 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/.well-known/security.txt")
def security_txt():
    body = ("Contact: https://github.com/apexseciq/apexsec-webscan/issues\n"
            "Expires: 2027-11-29T00:00:00.000Z\n"
            "Preferred-Languages: ar, en\n"
            "Canonical: https://apexsec-webscan.onrender.com/.well-known/security.txt\n")
    return body, 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/healthz")
def healthz():
    return "ok", 200


def _guard(limit=12):
    if not _rate_ok(_client_ip() + (":v" if limit > 12 else ""), limit=limit):
        return jsonify(ok=False, error="rate"), 429
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(ok=False, error="url"), 400
    url = _norm(data.get("url"))
    if not url:
        return jsonify(ok=False, error="url"), 400
    try:
        ok, reason = is_safe_url(url)
    except ValueError:                     # malformed port/host
        return jsonify(ok=False, error="url"), 400
    if not ok:
        if reason == "host does not resolve":
            return jsonify(ok=False, error="unreachable"), 400
        return jsonify(ok=False, error="blocked", detail=reason), 400
    return data, url


@app.route("/api/verify", methods=["POST"])
def api_verify():
    g = _guard()
    if not isinstance(g, tuple) or len(g) != 2 or not isinstance(g[0], dict):
        return g
    data, url = g
    return jsonify(ok=True, **start_verification(url))


@app.route("/api/verify/check", methods=["POST"])
def api_verify_check():
    g = _guard(limit=40)
    if not isinstance(g, tuple) or len(g) != 2 or not isinstance(g[0], dict):
        return g
    data, url = g
    d = check_verification(url)
    return jsonify(ok=True, verified=d["ok"], reason=d["reason"], http=d["http"], how=d["how"])


@app.route("/api/scan", methods=["POST"])
def api_scan():
    g = _guard()
    if not isinstance(g, tuple) or len(g) != 2 or not isinstance(g[0], dict):
        return g
    data, url = g
    mode = "fix" if data.get("mode") == "fix" else "detect"
    res = run_scan(url, mode, bool(data.get("deep")))
    if not res.get("ok", True):
        code = 503 if res.get("error") == "busy" else 502
        return jsonify(res), code
    return jsonify(res)


def _err(code, name):
    return jsonify(ok=False, error=name), code


@app.errorhandler(404)
def _e404(e):
    return _err(404, "not_found")


@app.errorhandler(405)
def _e405(e):
    return _err(405, "method")


@app.errorhandler(413)
def _e413(e):
    return _err(413, "too_large")


@app.errorhandler(500)
def _e500(e):
    return _err(500, "server")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
