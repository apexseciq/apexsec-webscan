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
from .ssrf import safe_create_connection

PROBE_ORIGIN = "https://apexsec-probe.invalid"
SECRET = os.environ.get("SECRET_KEY") or secrets.token_hex(16)


def F(fid, evidence=None, confidence="high", **params):
    return {"id": fid, "evidence": evidence, "confidence": confidence, "params": params}


# ---------------------------------------------------------------- ownership
def make_token(host: str) -> str:
    return hmac.new(SECRET.encode(), host.lower().encode(), hashlib.sha256).hexdigest()[:24]


_META_RE = re.compile(r"<meta\b[^>]*>", re.I)


def _meta_has_token(html: str, token: str) -> bool:
    for tag in _META_RE.findall(html or ""):
        if re.search(r"apexsec-verify", tag, re.I) and token in tag:
            return True
    return False


_BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
               "Chrome/124.0 Safari/537.36 ApexSecVerify/1.0")


def verify_detail(url: str) -> dict:
    """Check the site publishes our token (meta tag or well-known file) on this host or its www twin.
    Returns {ok, how, reason, http} - reason: blocked / unreachable / wrong-token / not-found."""
    pu = urlparse(url)
    host = (pu.hostname or "").lower()
    port = f":{pu.port}" if pu.port else ""
    token = make_token(host)
    twin = host[4:] if host.startswith("www.") else "www." + host
    sess = new_session()
    best_http, wrong, reached = None, False, False
    for h in (host, twin):
        for scheme in ("https", "http"):
            for ua in (None, _BROWSER_UA):
                hdr = {"User-Agent": ua} if ua else None
                got = None
                try:
                    r = fetch(sess, f"{scheme}://{h}{port}/.well-known/apexsec-verify.txt", headers=hdr, timeout=7)
                    reached = True
                    if r.status == 200 and token in r.text[:500]:
                        return {"ok": True, "how": "file", "reason": "ok", "http": r.status}
                    if r.status == 200 and "apexsec" in r.text[:500].lower():
                        wrong = True
                except Exception:
                    pass
                try:
                    r = fetch(sess, f"{scheme}://{h}{port}/", headers=hdr, timeout=7)
                    reached = True
                    got = r.status
                    if _meta_has_token(r.text, token):
                        return {"ok": True, "how": "meta", "reason": "ok", "http": r.status}
                    if re.search(r"apexsec-verify", r.text or "", re.I):
                        wrong = True
                    if r.status == 200 or best_http is None or best_http in (401, 403, 429, 503):
                        best_http = r.status if best_http != 200 else 200
                except Exception:
                    pass
                if got not in (401, 403, 429, 503):
                    break  # retry with a browser-like UA only when the site blocked us
    if wrong:
        reason = "wrong-token"
    elif not reached:
        reason = "unreachable"
    elif best_http in (401, 403, 429, 503):
        reason = "blocked"
    else:
        reason = "not-found"
    return {"ok": False, "how": None, "reason": reason, "http": best_http}


def verify_ownership(url: str, detail: bool = False):
    d = verify_detail(url)
    return (d["ok"], d["reason"]) if detail else d["ok"]


# ---------------------------------------------------------------------- TLS
def check_tls(url):
    out, meta = [], {}
    p = urlparse(url)
    if p.scheme != "https":
        return [F("no-https", evidence=url)], meta
    host, port = p.hostname, p.port or 443
    try:
        with safe_create_connection((host, port), timeout=8) as raw:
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
    else:
        for name, ver in legacy_tls(host, port):
            out.append(F("legacy-tls", evidence=f"handshake succeeded with {name}", proto=name))
    return out, meta


def legacy_tls(host, port):
    """Return [(name, version)] of deprecated protocols the server still accepts.
    Only a successful handshake is reported (never a guess), so no false positives."""
    found = []
    for name, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ctx.maximum_version = ver
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            with safe_create_connection((host, port), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname=host):
                    found.append((name, ver))
        except Exception:
            continue
    return found


# ------------------------------------------------------------------ headers
def analyze_csp(csp: str):
    d = {}
    for part in csp.split(";"):
        t = part.strip().split()
        if t:
            d[t[0].lower()] = t[1:]
    script = d.get("script-src", d.get("default-src", []))
    issues = []
    safe_nonce = any(s.lower().startswith(("'nonce-", "'sha")) or s.lower() == "'strict-dynamic'" for s in script)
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
            m = re.search(r"max-age\s*=\s*[\"']?(\d+)", hsts, re.I)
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
    if "nosniff" not in [t.strip() for t in h.get("x-content-type-options", "").lower().split(",")]:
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
        mixed = re.findall(r'<(?:script|iframe)\b[^>]*?\ssrc=["\']?(http://[^"\'\s>]+)', html, re.I)
        for tag in re.findall(r"<link\b[^>]*>", html, re.I):
            rel = re.search(r'\brel=["\']?([^"\'>]+)', tag, re.I)
            href = re.search(r'\bhref=["\']?(http://[^"\'\s>]+)', tag, re.I)
            if href and rel and re.search(r"stylesheet|preload|modulepreload|icon", rel.group(1), re.I):
                mixed.append(href.group(1))
        if mixed:
            out.append(F("mixed-content", evidence=", ".join(mixed[:3]), count=len(mixed)))
        bad = [m for m in re.findall(r'<form[^>]+action=["\'](http://[^"\']+)', html, re.I)]
        if bad:
            out.append(F("form-http", evidence=bad[0]))
    else:
        if re.search(r'<input\b[^>]*\btype\s*=\s*["\']?password', html, re.I):
            out.append(F("password-over-http"))
    ext = set()
    for m in re.finditer(r"<script\b([^>]*)>", html, re.I):
        attrs = m.group(1)
        src = re.search(r'src=["\'](https?://[^"\']+)', attrs, re.I)
        if src and "integrity=" not in attrs.lower():
            h = urlparse(src.group(1)).hostname
            if h and _registrable(h) != _registrable(host):
                ext.add(h)
    if ext:
        out.append(F("sri-missing", evidence=", ".join(sorted(ext)[:4]), confidence="medium", count=len(ext)))
    for tag in _META_RE.findall(html):
        if re.search(r'name=["\']?generator\b', tag, re.I):
            c = re.search(r'content=["\']([^"\']*\d+\.\d+[^"\']*)', tag, re.I)
            if c:
                out.append(F("disclose-version", evidence=f"generator: {c.group(1)}", header="meta generator"))
                break
    return out


# --------------------------------------------------------------- libraries
def _v(txt):
    try:
        return tuple(int(x) for x in txt.split(".")[:3])
    except ValueError:
        return None


LIBS = [
    # name, regex(version group 1), vulnerable(v)->bool, npm pkg, note(ar/en shared English+Arabic in one)
    ("jQuery", r"jquery[-.@/](\d+\.\d+\.\d+)", lambda v: v < (3, 5, 0), "jquery",
     "jQuery < 3.5.0 has XSS flaws (CVE-2020-11022 / CVE-2020-11023)."),
    ("Bootstrap", r"bootstrap[-.@/](\d+\.\d+\.\d+)", lambda v: v < (3, 4, 1) or (4, 0, 0) <= v < (4, 3, 1), "bootstrap",
     "Bootstrap versions before 3.4.1 / 4.3.1 have XSS flaws (CVE-2019-8331)."),
    ("AngularJS", r"angular(?:js)?[-.@/](1\.\d+\.\d+)", lambda v: True, "@angular/core",
     "AngularJS 1.x reached end-of-life and has unpatched XSS issues (CVE-2022-25869)."),
    ("Lodash", r"lodash[-.@/](\d+\.\d+\.\d+)", lambda v: v < (4, 17, 21), "lodash",
     "Lodash < 4.17.21 has command-injection / prototype-pollution flaws (CVE-2021-23337)."),
    ("Moment.js", r"moment[-.@/](\d+\.\d+\.\d+)", lambda v: v < (2, 29, 4), "moment",
     "Moment.js < 2.29.4 has a ReDoS flaw (CVE-2022-31129)."),
]


def check_libs(page):
    html = page.text
    urls = re.findall(r'<(?:script|link)[^>]+(?:src|href)=["\']([^"\']+)', html, re.I)
    out, seen = [], set()
    for name, rx, bad, pkg, note in LIBS:
        for u in urls:
            m = re.search(rx, u, re.I)
            v = _v(m.group(1)) if m else None
            if v and bad(v) and name not in seen:
                seen.add(name)
                out.append(F("outdated-lib", evidence=u[:120], confidence="high", lib=name,
                             ver=m.group(1), pkg=pkg, note=note))
    return out


# --------------------------------------------------------------- DNS / email
def _registrable(host):
    host = host.lower().rstrip(".")
    parts = host.split(".")
    if len(parts) <= 2 or re.fullmatch(r"[\d.]+", host):
        return host
    if parts[-2] in ("co", "com", "org", "net", "gov", "edu", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def check_dns(host):
    try:
        import dns.resolver
    except Exception:
        return [], {}
    dom = _registrable(host)
    res = dns.resolver.Resolver()
    res.lifetime = res.timeout = 4

    def txt(name):
        try:
            return ["".join(x.decode() if isinstance(x, bytes) else x for x in r.strings) for r in res.resolve(name, "TXT")]
        except Exception:
            return []

    try:
        has_mx = bool(list(res.resolve(dom, "MX")))
    except Exception:
        has_mx = False
    meta = {"mail_domain": dom, "has_mx": has_mx}
    out = []
    try:
        has_caa = bool(list(res.resolve(dom, "CAA")))
    except Exception as e:
        has_caa = None if e.__class__.__name__ in ("Timeout", "NoNameservers", "LifetimeTimeout") else False
    if has_caa is False:
        out.append(F("caa-missing", evidence=dom, confidence="medium"))
    if not has_mx:
        return out, meta
    spf = [t for t in txt(dom) if t.lower().startswith("v=spf1")]
    if not spf:
        out.append(F("spf-missing", evidence=dom))
    else:
        m = re.search(r"([+?~-]?)all\b", spf[0])
        q = m.group(1) if m else ""
        if m and q in ("+", "", "?"):
            out.append(F("spf-permissive", evidence=spf[0][:100], policy=(q or "+") + "all"))
    dm = [t for t in txt("_dmarc." + dom) if t.lower().startswith("v=dmarc1")]
    if not dm:
        out.append(F("dmarc-missing", evidence=f"_dmarc.{dom}"))
    elif re.search(r"\bp=none\b", dm[0], re.I):
        out.append(F("dmarc-weak", evidence=dm[0][:100]))
    return out, meta


# --------------------------------------------------------------- deep probes
def _hdr(sess, url, **kw):
    try:
        return fetch(sess, url, follow=False, timeout=7, **kw)
    except Exception:
        return None


PROBES = [
    # path, validator(text, bytes, headers), finding id, severity-note
    ("/.env", lambda t, b, h: bool(re.search(r"^[A-Z][A-Z0-9_]{2,}\s*=", t, re.M)) and "<html" not in t[:300].lower(), "exp-env"),
    ("/.env.local", lambda t, b, h: bool(re.search(r"^[A-Z][A-Z0-9_]{2,}\s*=", t, re.M)) and "<html" not in t[:300].lower(), "exp-env"),
    ("/.env.production", lambda t, b, h: bool(re.search(r"^[A-Z][A-Z0-9_]{2,}\s*=", t, re.M)) and "<html" not in t[:300].lower(), "exp-env"),
    ("/.env.backup", lambda t, b, h: bool(re.search(r"^[A-Z][A-Z0-9_]{2,}\s*=", t, re.M)) and "<html" not in t[:300].lower(), "exp-env"),
    ("/dump.sql", lambda t, b, h: bool(re.search(r"CREATE TABLE|INSERT INTO", t)), "exp-backup"),
    ("/db.sql", lambda t, b, h: bool(re.search(r"CREATE TABLE|INSERT INTO", t)), "exp-backup"),
    ("/site.zip", lambda t, b, h: b[:2] == b"PK", "exp-backup"),
    ("/www.zip", lambda t, b, h: b[:2] == b"PK", "exp-backup"),
    ("/backup.tar.gz", lambda t, b, h: b[:2] == b"\x1f\x8b", "exp-backup"),
    ("/wp-config.php.old", lambda t, b, h: "DB_PASSWORD" in t, "exp-backup"),
    ("/wp-config.php~", lambda t, b, h: "DB_PASSWORD" in t, "exp-backup"),
    ("/.git/index", lambda t, b, h: b[:4] == b"DIRC", "exp-git"),
    ("/actuator/heapdump", lambda t, b, h: b[:12] == b"JAVA PROFILE", "exp-actuator"),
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
    ("/console", lambda t, b, h: "Werkzeug" in t and "console" in t.lower(), "exp-debug"),
    ("/_profiler/", lambda t, b, h: "Symfony Profiler" in t, "exp-debug"),
    ("/elmah.axd", lambda t, b, h: "Error Log for" in t, "exp-debug"),
    ("/.idea/workspace.xml", lambda t, b, h: "<project" in t, "exp-idea"),
    ("/wp-json/wp/v2/users", lambda t, b, h: t.lstrip().startswith("[") and '"slug"' in t, "exp-wpusers"),
    ("/xmlrpc.php", lambda t, b, h: "XML-RPC server accepts POST requests only" in t, "exp-xmlrpc"),
    ("/swagger.json", lambda t, b, h: '"swagger"' in t[:200] or '"openapi"' in t[:200], "exp-openapi"),
    ("/openapi.json", lambda t, b, h: '"openapi"' in t[:200], "exp-openapi"),
    ("/v2/api-docs", lambda t, b, h: '"swagger"' in t[:200], "exp-openapi"),
    ("/uploads/", lambda t, b, h: "Index of /" in t[:400], "dir-listing"),
    ("/backup/", lambda t, b, h: "Index of /" in t[:400], "dir-listing"),
    ("/files/", lambda t, b, h: "Index of /" in t[:400], "dir-listing"),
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
    if "html" in page.headers.get("content-type", "html"):
        findings += check_libs(page)
    dns_f, dns_meta = check_dns(urlparse(page.url).hostname or "")
    findings += dns_f
    meta.update(dns=dns_meta)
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
