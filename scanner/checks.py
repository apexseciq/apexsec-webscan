"""Passive security checks. Nothing here sends exploit payloads, injections or
brute force. Level 1 (always): reads the homepage response, TLS certificate and
headers. Level 2 (deep, ONLY after domain-ownership verification): probes a short
list of well-known sensitive paths and validates file CONTENT (not just status
code) to avoid false positives.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse

from .http import Blocked, fetch, new_session

PROBE_ORIGIN = "https://apexsec-probe.invalid"
SECRET = os.environ.get("SECRET_KEY") or secrets.token_hex(16)


def F(fid, evidence=None, confidence="high", **params):
    return {"id": fid, "evidence": evidence, "confidence": confidence, "params": params}


# ---------------------------------------------------------------- ownership
def make_token(host: str) -> str:
    return hmac.new(SECRET.encode(), host.lower().encode(), hashlib.sha256).hexdigest()[:24]


def verify_ownership(url: str) -> bool:
    host = urlparse(url).hostname or ""
    token = make_token(host)
    sess = new_session()
    for scheme in ("https", "http"):
        try:
            r = fetch(sess, f"{scheme}://{host}/.well-known/apexsec-verify.txt", timeout=6)
            if r.status == 200 and token in r.text[:500]:
                return True
        except Exception:
            pass
        try:
            r = fetch(sess, f"{scheme}://{host}/", timeout=6)
            m = re.search(r'<meta[^>]+name=["\']apexsec-verify["\'][^>]+content=["\']([^"\']+)', r.text, re.I)
            if m and m.group(1).strip() == token:
                return True
        except Exception:
            pass
    return False


# ---------------------------------------------------------------------- TLS
def check_tls(url):
    out, meta = [], {}
    p = urlparse(url)
    if p.scheme != "https":
        return [F("no-https", evidence=url)], meta
    host, port = p.hostname, p.port or 443
    try:
        with socket.create_connection((host, port), timeout=8) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as s:
                cert, proto = s.getpeercert(), s.version()
    except ssl.SSLCertVerificationError as e:
        return [F("tls-invalid", evidence=str(e.verify_message))], meta
    except Exception as e:
        return [F("tls-error", evidence=str(e)[:160], confidence="medium")], meta
    exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days = (exp - datetime.now(timezone.utc)).days
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    meta.update(tls=proto, cert_days_left=days, cert_issuer=issuer.get("organizationName", ""))
    if days < 0:
        out.append(F("cert-expired", evidence=f"{abs(days)}d", days=abs(days)))
    elif days < 14:
        out.append(F("cert-expiring", evidence=f"{days}d", days=days))
    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(F("weak-tls", evidence=proto, proto=proto))
    return out, meta


# ------------------------------------------------------------------ headers
def analyze_csp(csp: str):
    d = {}
    for part in csp.split(";"):
        t = part.strip().split()
        if t:
            d[t[0].lower()] = t[1:]
    script = d.get("script-src", d.get("default-src", []))
    issues = []
    safe_nonce = any(s.startswith(("'nonce-", "'sha")) for s in script)
    if "'unsafe-inline'" in script and not safe_nonce:
        issues.append("script-src allows 'unsafe-inline'")
    if "'unsafe-eval'" in script:
        issues.append("script-src allows 'unsafe-eval'")
    if any(s in ("*", "http:", "data:") for s in script):
        issues.append("script-src allows wildcard/http:/data: sources")
    if "default-src" not in d and "script-src" not in d:
        issues.append("no script-src / default-src")
    return issues


def check_headers(page):
    out, h = [], page.headers
    https = urlparse(page.url).scheme == "https"
    if https:
        hsts = h.get("strict-transport-security")
        if not hsts:
            out.append(F("hsts-missing"))
        else:
            m = re.search(r"max-age=(\d+)", hsts, re.I)
            age = int(m.group(1)) if m else 0
            if age < 15552000:
                out.append(F("hsts-weak", evidence=hsts, age=age))
    csp = h.get("content-security-policy")
    if not csp:
        out.append(F("csp-missing"))
    else:
        issues = analyze_csp(csp)
        if issues:
            out.append(F("csp-weak", evidence="; ".join(issues), confidence="medium"))
    fa = bool(csp and "frame-ancestors" in csp.lower())
    if "x-frame-options" not in h and not fa:
        out.append(F("xfo-missing"))
    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(F("xcto-missing"))
    if "referrer-policy" not in h:
        out.append(F("referrer-missing"))
    if "permissions-policy" not in h:
        out.append(F("permissions-missing"))
    for key in ("server", "x-powered-by", "x-aspnet-version"):
        v = h.get(key, "")
        if re.search(r"\d+\.\d+", v):
            out.append(F("disclose-version", evidence=f"{key}: {v}", header=key))
    acao, acac = h.get("access-control-allow-origin", ""), h.get("access-control-allow-credentials", "").lower() == "true"
    if acao == PROBE_ORIGIN and acac:
        out.append(F("cors-reflect-creds", evidence=f"ACAO: {acao}; ACAC: true"))
    elif acao == PROBE_ORIGIN:
        out.append(F("cors-reflect", evidence=f"ACAO: {acao}", confidence="medium"))
    elif acao == "*" and acac:
        out.append(F("cors-wildcard-creds", evidence="ACAO: *; ACAC: true", confidence="medium"))
    return out


# ------------------------------------------------------------------ cookies
SESSION_RE = re.compile(r"(sess|sid|token|auth|jwt|login|csrf)", re.I)


def check_cookies(page):
    out = []
    https = urlparse(page.url).scheme == "https"
    for raw in page.set_cookies:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0]
        flags = {p.split("=", 1)[0].lower() for p in parts[1:]}
        missing = []
        if https and "secure" not in flags:
            missing.append("Secure")
        if "httponly" not in flags:
            missing.append("HttpOnly")
        if "samesite" not in flags:
            missing.append("SameSite")
        if missing:
            sess = bool(SESSION_RE.search(name))
            out.append(F("cookie-flags", evidence=f"{name}: {', '.join(missing)}",
                         confidence="high" if sess else "low", name=name,
                         missing=", ".join(missing), sensitive=sess))
    return out


# --------------------------------------------------------------------- HTML
def check_html(page):
    out = []
    if "html" not in page.headers.get("content-type", "html"):
        return out
    html = page.text
    host = urlparse(page.url).hostname or ""
    https = urlparse(page.url).scheme == "https"
    if https:
        mixed = re.findall(r'<(?:script|iframe|link)[^>]+(?:src|href)=["\'](http://[^"\']+)', html, re.I)
        if mixed:
            out.append(F("mixed-content", evidence=", ".join(mixed[:3]), count=len(mixed)))
        bad = [m for m in re.findall(r'<form[^>]+action=["\'](http://[^"\']+)', html, re.I)]
        if bad:
            out.append(F("form-http", evidence=bad[0]))
    else:
        if re.search(r'<input[^>]+type=["\']password', html, re.I):
            out.append(F("password-over-http"))
    ext = set()
    for m in re.finditer(r"<script\b([^>]*)>", html, re.I):
        attrs = m.group(1)
        src = re.search(r'src=["\'](https?://[^"\']+)', attrs, re.I)
        if src and "integrity=" not in attrs.lower():
            h = urlparse(src.group(1)).hostname
            if h and h != host:
                ext.add(h)
    if ext:
        out.append(F("sri-missing", evidence=", ".join(sorted(ext)[:4]), confidence="medium", count=len(ext)))
    g = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']*\d+\.\d+[^"\']*)', html, re.I)
    if g:
        out.append(F("disclose-version", evidence=f"generator: {g.group(1)}", header="meta generator"))
    return out


# --------------------------------------------------------------- deep probes
def _hdr(sess, url, **kw):
    try:
        return fetch(sess, url, follow=False, timeout=7, **kw)
    except Exception:
        return None


PROBES = [
    # path, validator(text, bytes, headers), finding id, severity-note
    ("/.env", lambda t, b, h: bool(re.search(r"^[A-Z][A-Z0-9_]{2,}\s*=", t, re.M)) and "<html" not in t[:300].lower(), "exp-env"),
    ("/.git/HEAD", lambda t, b, h: t.strip().startswith("ref:"), "exp-git"),
    ("/.git/config", lambda t, b, h: "[core]" in t, "exp-git"),
    ("/.htpasswd", lambda t, b, h: bool(re.match(r"^\w[\w.-]*:\$?\w+", t)), "exp-htpasswd"),
    ("/phpinfo.php", lambda t, b, h: "PHP Version" in t, "exp-phpinfo"),
    ("/server-status", lambda t, b, h: "Apache Server Status" in t, "exp-status"),
    ("/actuator/env", lambda t, b, h: "propertySources" in t, "exp-actuator"),
    ("/backup.sql", lambda t, b, h: bool(re.search(r"CREATE TABLE|INSERT INTO", t)), "exp-backup"),
    ("/database.sql", lambda t, b, h: bool(re.search(r"CREATE TABLE|INSERT INTO", t)), "exp-backup"),
    ("/backup.zip", lambda t, b, h: b[:2] == b"PK", "exp-backup"),
    ("/wp-config.php.bak", lambda t, b, h: "DB_PASSWORD" in t, "exp-backup"),
    ("/config.php.bak", lambda t, b, h: "<?php" in t or "password" in t.lower(), "exp-backup"),
    ("/.DS_Store", lambda t, b, h: b[:8] == b"\x00\x00\x00\x01Bud1", "exp-dsstore"),
]


def check_deep(base_url):
    out = []
    p = urlparse(base_url)
    root = f"{p.scheme}://{p.netloc}"
    sess = new_session()
    baseline = _hdr(sess, f"{root}/apexsec-{secrets.token_hex(6)}")
    base_hash = hashlib.sha1(baseline.body).hexdigest() if baseline and baseline.status == 200 else None

    def probe(item):
        path, validator, fid = item
        r = _hdr(sess, root + path)
        if not r or r.status != 200 or not r.body:
            return None
        if base_hash and hashlib.sha1(r.body).hexdigest() == base_hash:
            return None  # soft-404 / SPA catch-all
        if validator(r.text, r.body, r.headers):
            return F(fid, evidence=f"{path} → HTTP 200", path=path)
        return None

    with ThreadPoolExecutor(max_workers=6) as ex:
        seen = set()
        for f in ex.map(probe, PROBES):
            if f and (f["id"], f["params"]["path"]) not in seen:
                seen.add((f["id"], f["params"]["path"]))
                out.append(f)

    r = _hdr(sess, root + "/", method="OPTIONS")
    if r:
        allow = r.headers.get("allow", "")
        risky = [m for m in ("TRACE", "PUT", "DELETE") if m in allow.upper()]
        if risky:
            out.append(F("methods-risky", evidence=f"Allow: {allow}", confidence="medium", methods=", ".join(risky)))
    s = _hdr(sess, root + "/.well-known/security.txt")
    if not s or s.status != 200 or "contact" not in s.text.lower():
        out.append(F("no-security-txt", confidence="medium"))
    return out


# --------------------------------------------------------------------- main
def run_checks(url: str, deep: bool):
    sess = new_session()
    page = fetch(sess, url, headers={"Origin": PROBE_ORIGIN})
    findings, meta = [], {"final_url": page.url, "status": page.status,
                          "redirects": len(page.chain) - 1}
    tls, tmeta = check_tls(page.url)
    meta.update(tmeta)
    findings += tls
    findings += check_headers(page)
    findings += check_cookies(page)
    findings += check_html(page)
    if urlparse(page.url).scheme == "https":
        try:
            r = fetch(sess, page.url.replace("https://", "http://", 1), follow=False, timeout=6)
            loc = r.headers.get("location", "")
            if not (300 <= r.status < 400 and loc.startswith("https://")):
                findings.append(F("no-http-redirect", evidence=f"HTTP {r.status}"))
        except Blocked:
            pass
        except Exception:
            pass
    if deep:
        findings += check_deep(page.url)
    return findings, meta
