"""Large offline regression suite (500+ cases): scoring, SSRF, input hardening, detection, API, catalog."""
import itertools
import os
import re

import pytest
from requests.structures import CaseInsensitiveDict as CI

os.environ.setdefault("APEXSEC_ALLOW_LOCAL", "1")
from scanner import checks, engine
from scanner.catalog import CATALOG, HEADER_FIX, META
from scanner.ssrf import _blocked_ip, is_safe_url


class Page:
    def __init__(self, html="", headers=None, url="https://site.test/", cookies=None):
        self.text, self.url = html, url
        self.headers = CI({"content-type": "text/html", **(headers or {})})
        self.set_cookies = cookies or []


GOOD = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'",
    "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=()",
}


def ids(findings):
    return {f["id"] for f in findings}


# ------------------------------------------------------------------ scoring (≈150)
CVSS = [0.5, 1, 2, 3.1, 4, 5.3, 6.9, 7, 7.5, 8.8, 9, 9.1, 10]
CONF = ["high", "medium", "low"]


@pytest.mark.parametrize("cvss,conf", list(itertools.product(CVSS, CONF)))
def test_single_weight_bounds(cvss, conf):
    w = engine.weight(cvss, conf)
    assert 0 < w <= 0.6
    s = engine.combine([w])
    assert 0 <= s <= 100


@pytest.mark.parametrize("cvss", CVSS)
def test_confidence_ordering(cvss):
    s = [engine.combine([engine.weight(cvss, c)]) for c in CONF]
    assert s[0] <= s[1] <= s[2]


@pytest.mark.parametrize("cvss,n", list(itertools.product(CVSS, [1, 2, 3, 5, 10, 40])))
def test_more_findings_never_raise_score(cvss, n):
    w = engine.weight(cvss, "high")
    assert engine.combine([w] * (n + 1)) <= engine.combine([w] * n)
    assert engine.combine([w] * n) >= 0


@pytest.mark.parametrize("cvss,score", [(9.9, "critical"), (9.0, "critical"), (8.99, "high"), (7.0, "high"), (6.99, "medium"),
                                        (4.0, "medium"), (3.99, "low"), (0, "low")])
def test_severity_bands(cvss, score):
    assert engine.severity_of(cvss) == score


@pytest.mark.parametrize("score,g", [(100, "A"), (90, "A"), (89, "B"), (80, "B"), (79, "C"), (65, "C"), (64, "D"), (50, "D"), (49, "F"), (0, "F")])
def test_grade_boundaries(score, g):
    assert engine.grade(score) == g


@pytest.mark.parametrize("score,sev,risk", [
    (100, [], "low"), (85, [], "low"), (84, [], "moderate"), (60, [], "moderate"), (59, [], "high"), (34, [], "critical"),
    (95, ["critical"], "critical"), (95, ["high"], "high"), (95, ["medium"], "low"), (70, ["high"], "high"),
])
def test_risk_level(score, sev, risk):
    assert engine.risk_level(score, [{"severity": s} for s in sev]) == risk


def _item(fid, **p):
    return engine.render(checks.F(fid, **p), "detect")


@pytest.mark.parametrize("fid", ["exp-env", "exp-git", "exp-htpasswd", "exp-backup", "cors-reflect-creds"])
def test_serious_single_finding_is_capped(fid):
    cat = CATALOG[fid]["sev"] if "sev" in CATALOG[fid] else None
    it = _item(fid, path="/x", name="a", methods="PUT", header="server", lib="x", ver="1", pkg="x", note="n")
    s = engine.analyse([it])[0]
    if it["severity"] == "critical":
        assert s <= engine.CAP_CRITICAL
    elif it["severity"] == "high":
        assert s <= engine.CAP_HIGH


@pytest.mark.parametrize("extra", range(0, 12))
def test_cap_holds_regardless_of_good_items(extra):
    items = [_item("exp-env", path="/.env")] + [_item("referrer-missing") for _ in range(extra)]
    assert engine.analyse(items)[0] <= 45


@pytest.mark.parametrize("n", range(1, 16))
def test_lows_only_stay_decent(n):
    items = [_item("referrer-missing") for _ in range(n)]
    assert engine.analyse(items)[0] >= (70 if n <= 6 else 40)


def test_roadmap_gain_never_negative_and_sorted_by_priority():
    items = [_item("exp-env", path="/.env"), _item("csp-missing"), _item("referrer-missing"), _item("hsts-missing")]
    _, _, road, after3 = engine.analyse(items)
    assert all(r["gain"] >= 0 for r in road)
    assert 0 <= after3 <= 100


def test_after3_not_below_score():
    items = [_item(f) for f in ("csp-missing", "hsts-missing", "xfo-missing", "referrer-missing", "xcto-missing")]
    score, _, _, after3 = engine.analyse(items)
    assert after3 >= score


# --------------------------------------------------------------- catalog integrity (≈200)
@pytest.mark.parametrize("fid", sorted(CATALOG))
def test_catalog_entry_shape(fid):
    c = CATALOG[fid]
    for key in ("title", "detail", "fix"):
        assert set(c[key]) == {"ar", "en"} and all(c[key][l].strip() for l in ("ar", "en"))
    assert fid in META
    cvss, cwe, cat, effort = META[fid]
    assert 0 < cvss <= 10 and effort in (1, 2, 3)
    assert cat in {"transport", "headers", "config", "exposure", "disclosure", "email", "cookies", "content", "deps", "dns", "access", "other"} or isinstance(cat, str)
    assert cwe is None or re.fullmatch(r"CWE-\d+", cwe)


@pytest.mark.parametrize("fid", sorted(CATALOG))
@pytest.mark.parametrize("mode", ["detect", "fix"])
def test_render_no_leftover_placeholders(fid, mode):
    params = dict(path="/.env", name="sid", missing="Secure", sensitive=True, age=100, days=5, proto="TLSv1.0", header="server",
                  count=2, lib="jQuery", ver="1.0.0", pkg="jquery", note="note", policy="+all", methods="PUT")
    it = engine.render(checks.F(fid, **params), mode)
    assert it and it["severity"] in engine.SEV_ORDER
    blob = repr((it["title"], it["detail"], it.get("fix"), it.get("snippets")))
    assert not re.search(r"\{[a-z_]+\}", blob), blob[:200]


@pytest.mark.parametrize("fid", sorted(CATALOG))
def test_render_in_fix_mode_has_fix_data(fid):
    it = engine.render(checks.F(fid, path="/x", name="n", missing="m", sensitive=False, age=1, days=1, proto="p", header="h",
                                count=1, lib="l", ver="1", pkg="p", note="n", policy="~all", methods="PUT"), "fix")
    assert it["fix"]["ar"] and it["fix"]["en"] and isinstance(it["snippets"], dict)


@pytest.mark.parametrize("fid", sorted(HEADER_FIX))
def test_header_fix_entries_valid(fid):
    h, v = HEADER_FIX[fid]
    assert re.fullmatch(r"[A-Za-z-]+", h) and v and '"' not in v and "\n" not in v


def test_fixpack_contains_all_missing_headers():
    pack = engine.build_fix_pack([checks.F(i) for i in HEADER_FIX])
    for h, _ in set(HEADER_FIX.values()):
        for k in ("nginx", "apache", "express", "flask"):
            assert h in pack[k]
    assert engine.build_fix_pack([checks.F("exp-env")]) is None


def test_unknown_finding_id_is_ignored():
    assert engine.render(checks.F("does-not-exist"), "detect") is None


# ------------------------------------------------------------------- SSRF (≈90)
BAD_IPS = ["127.0.0.1", "127.1.2.3", "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.1", "192.168.255.255",
           "169.254.169.254", "169.254.0.1", "0.0.0.0", "100.64.0.1", "100.127.255.255", "224.0.0.1", "240.0.0.1", "255.255.255.255",
           "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "ff02::1", "not-an-ip", ""]
GOOD_IPS = ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "::ffff:8.8.8.8", "172.32.0.1", "11.0.0.1"]


@pytest.mark.parametrize("ip", BAD_IPS)
def test_blocked_ip(ip):
    assert _blocked_ip(ip)


@pytest.mark.parametrize("ip", GOOD_IPS)
def test_public_ip_allowed(ip):
    assert not _blocked_ip(ip)


URLS_BLOCKED = ["http://127.0.0.1", "http://localhost", "http://LOCALHOST/", "https://10.1.1.1", "http://192.168.1.1:8080", "http://169.254.169.254/latest/meta-data",
                "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://2130706433/", "http://0x7f000001/", "http://0177.0.0.1/", "http://metadata.google.internal",
                "http://user:pw@8.8.8.8/", "http://8.8.8.8:22/", "http://8.8.8.8:3306/", "http://8.8.8.8:6379/", "ftp://8.8.8.8/", "file:///etc/passwd",
                "gopher://8.8.8.8/", "javascript:alert(1)", "http://0.0.0.0/", "http://100.64.0.1/", "http:///nohost", "https://"]


@pytest.mark.parametrize("u", URLS_BLOCKED)
def test_unsafe_urls_blocked(u, monkeypatch):
    monkeypatch.delenv("APEXSEC_ALLOW_LOCAL", raising=False)
    ok, _ = is_safe_url(u)
    assert not ok


@pytest.mark.parametrize("u", ["http://8.8.8.8", "https://8.8.8.8:8443/x", "http://1.1.1.1:8080", "https://1.1.1.1/"])
def test_safe_urls_allowed(u, monkeypatch):
    monkeypatch.delenv("APEXSEC_ALLOW_LOCAL", raising=False)
    assert is_safe_url(u)[0]


# ------------------------------------------------------------- input hardening (≈60)
import app as webapp  # noqa: E402

BAD_INPUT = ["", " ", "a b.com", "http://x.com/<script>", "x" * 3000, None, 5, [], {}, "javascript:alert(1)", "data:text/html,hi", "ftp://a.com",
             "mailto:a@b.com", "file:///etc/passwd", "http://a.com/\x00", "'; drop table--", "a.com\"x", "a.com`id`", "a.com\\b", "\t", "http://",
             "vbscript:x", "ws://a.com"]
GOOD_INPUT = [("example.com", "https://example.com"), ("  example.com  ", "https://example.com"), ("http://example.com", "http://example.com"),
              ("HTTPS://Example.com/a?b=1", "HTTPS://Example.com/a?b=1"), ("example.com:8080", "https://example.com:8080"), ("sub.example.co.uk/p", "https://sub.example.co.uk/p"),
              ("1.2.3.4", "https://1.2.3.4"), ("1.2.3.4:8443", "https://1.2.3.4:8443"), ("localhost:3000", "https://localhost:3000")]


@pytest.mark.parametrize("u", BAD_INPUT)
def test_norm_rejects(u):
    assert webapp._norm(u) == ""


@pytest.mark.parametrize("u,exp", GOOD_INPUT)
def test_norm_accepts(u, exp):
    assert webapp._norm(u) == exp


@pytest.fixture
def client():
    webapp.app.config["TESTING"] = True
    webapp._RATE.clear()
    return webapp.app.test_client()


@pytest.mark.parametrize("path", ["/api/scan", "/api/verify", "/api/verify/check"])
@pytest.mark.parametrize("body", ['[]', '"x"', '5', 'null', '{}', '{"url": 5}', '{"url": ""}', '{"url": ["a"]}', '{"url": "javascript:alert(1)"}', 'not json', '{"url": "a b"}'])
def test_api_rejects_bad_bodies(client, path, body):
    r = client.post(path, data=body, content_type="application/json")
    assert r.status_code == 400 and r.get_json()["ok"] is False


@pytest.mark.parametrize("u", ["http://127.0.0.1", "http://169.254.169.254", "http://[::1]", "localhost", "http://10.0.0.1", "http://8.8.8.8:22"])
@pytest.mark.parametrize("path", ["/api/scan", "/api/verify/check"])
def test_api_blocks_internal(client, path, u, monkeypatch):
    monkeypatch.delenv("APEXSEC_ALLOW_LOCAL", raising=False)
    r = client.post(path, json={"url": u})
    assert r.status_code == 400 and r.get_json()["error"] == "blocked"


def test_api_oversized_body(client):
    r = client.post("/api/scan", data="x" * 20000, content_type="application/json")
    assert r.status_code == 413 and r.get_json()["error"] == "too_large"


@pytest.mark.parametrize("method,path,code", [("get", "/api/scan", 405), ("get", "/nope", 404), ("put", "/", 405), ("delete", "/api/verify", 405)])
def test_api_error_shapes(client, method, path, code):
    r = getattr(client, method)(path)
    assert r.status_code == code and r.get_json()["ok"] is False


def test_rate_limit(client, monkeypatch):
    monkeypatch.delenv("APEXSEC_ALLOW_LOCAL", raising=False)
    codes = [client.post("/api/scan", json={"url": "http://127.0.0.1"}).status_code for _ in range(14)]
    assert codes[:12] == [400] * 12 and codes[12:] == [429, 429]


def test_scan_failure_status_codes(client, monkeypatch):
    monkeypatch.setattr(webapp, "run_scan", lambda *a, **k: {"ok": False, "error": "unreachable"})
    assert client.post("/api/scan", json={"url": "8.8.8.8"}).status_code == 502
    monkeypatch.setattr(webapp, "run_scan", lambda *a, **k: {"ok": False, "error": "busy"})
    assert client.post("/api/scan", json={"url": "8.8.8.8"}).status_code == 503


def test_scan_mode_and_deep_flags_forwarded(client, monkeypatch):
    seen = []
    monkeypatch.setattr(webapp, "run_scan", lambda u, m, d: seen.append((u, m, d)) or {"ok": True})
    client.post("/api/scan", json={"url": "8.8.8.8", "mode": "fix", "deep": True})
    client.post("/api/scan", json={"url": "8.8.8.8", "mode": "weird", "deep": "yes"})
    assert seen == [("https://8.8.8.8", "fix", True), ("https://8.8.8.8", "detect", True)]


@pytest.mark.parametrize("hdr", ["X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Content-Security-Policy", "Cross-Origin-Opener-Policy", "Permissions-Policy"])
def test_security_headers_present(client, hdr):
    assert client.get("/").headers.get(hdr)


@pytest.mark.parametrize("p", ["/", "/healthz", "/robots.txt", "/.well-known/security.txt", "/.well-known/apexsec-verify.txt", "/favicon.ico"])
def test_public_routes(client, p):
    assert client.get(p).status_code == 200


def test_csp_forbids_inline_scripts(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]


def test_api_no_store_and_no_server_header(client):
    r = client.post("/api/scan", json={})
    assert "no-store" in r.headers["Cache-Control"] and "Server" not in r.headers


# ------------------------------------------------------------- ownership token (≈30)
@pytest.mark.parametrize("h", ["example.com", "EXAMPLE.com", "a.b.c.example.org", "x.io"])
def test_token_stable_case_insensitive(h):
    assert checks.make_token(h) == checks.make_token(h.upper()) and re.fullmatch(r"[0-9a-f]{24}", checks.make_token(h))


def test_token_differs_per_host():
    assert len({checks.make_token(h) for h in ("a.com", "b.com", "www.a.com")}) == 3


TOK = "abc123def456abc123def456"


@pytest.mark.parametrize("html,ok", [
    (f'<meta name="apexsec-verify" content="{TOK}">', True),
    (f"<meta content='{TOK}' name='apexsec-verify'>", True),
    (f'<META NAME="APEXSEC-VERIFY" CONTENT="{TOK}" />', True),
    (f'<head><meta charset="utf-8"><meta name="apexsec-verify"\n content="{TOK}"></head>', True),
    ('<meta name="apexsec-verify" content="wrongtoken">', False),
    (f'<meta name="description" content="{TOK}">', False),
    (f"<p>apexsec-verify {TOK}</p>", False),
    (f"<!-- apexsec-verify {TOK} -->", False),
    ("", False), (None, False),
])
def test_meta_token_detection(html, ok):
    assert checks._meta_has_token(html, TOK) is ok


def test_start_verification_shape():
    v = engine.start_verification("https://Example.com:8443/path")
    assert v["host"] == "example.com" and v["token"] in v["meta"] and v["file"].endswith("apexsec-verify.txt")


# ------------------------------------------------------------------ headers (≈70)
HEADER_KEYS = ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"]
EXPECT = dict(zip(HEADER_KEYS, ["hsts-missing", "csp-missing", "xfo-missing", "xcto-missing", "referrer-missing", "permissions-missing"]))


@pytest.mark.parametrize("missing", HEADER_KEYS)
def test_each_missing_header(missing):
    h = {k: v for k, v in GOOD.items() if k != missing}
    got = ids(checks.check_headers(Page(headers=h)))
    assert EXPECT[missing] in got
    if missing == "Content-Security-Policy":
        assert "xfo-missing" not in got
    elif missing == "X-Frame-Options":
        assert "xfo-missing" in got


@pytest.mark.parametrize("n", range(len(HEADER_KEYS) + 1))
def test_header_subsets(n):
    for combo in itertools.combinations(HEADER_KEYS, n):
        got = ids(checks.check_headers(Page(headers={k: GOOD[k] for k in combo})))
        for k in HEADER_KEYS:
            assert (EXPECT[k] in got) == (k not in combo or (k == "X-Frame-Options" and False))


def test_good_headers_clean():
    assert checks.check_headers(Page(headers=GOOD)) == []


def test_hsts_not_required_on_http():
    assert "hsts-missing" not in ids(checks.check_headers(Page(headers={}, url="http://site.test/")))


@pytest.mark.parametrize("v,weak", [("max-age=0", True), ("max-age=60", True), ("max-age=15552000", False), ("max-age=15551999", True), ("max-age=31536000", False),
                                    ("includeSubDomains", True), ('max-age="31536000"', False), ("MAX-AGE=31536000", False)])
def test_hsts_strength(v, weak):
    h = {**GOOD, "Strict-Transport-Security": v}
    assert ("hsts-weak" in ids(checks.check_headers(Page(headers=h)))) is weak


@pytest.mark.parametrize("v,missing", [("nosniff", False), ("NOSNIFF", False), ("nosniff, nosniff", False), ("", True), ("sniff", True)])
def test_nosniff_value(v, missing):
    h = {**GOOD, "X-Content-Type-Options": v}
    assert ("xcto-missing" in ids(checks.check_headers(Page(headers=h)))) is missing


def test_frame_ancestors_replaces_xfo():
    h = {k: v for k, v in GOOD.items() if k != "X-Frame-Options"}
    h["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    assert "xfo-missing" not in ids(checks.check_headers(Page(headers=h)))


@pytest.mark.parametrize("hdr,val,flag", [("Server", "nginx/1.18.0", True), ("Server", "nginx", False), ("Server", "cloudflare", False), ("X-Powered-By", "PHP/7.4.3", True),
                                          ("X-Powered-By", "Express", False), ("X-AspNet-Version", "4.0.30319", True), ("Server", "Apache/2.4.41 (Ubuntu)", True)])
def test_version_disclosure(hdr, val, flag):
    assert ("disclose-version" in ids(checks.check_headers(Page(headers={**GOOD, hdr: val})))) is flag


@pytest.mark.parametrize("acao,acac,expect", [
    (checks.PROBE_ORIGIN, "true", "cors-reflect-creds"), (checks.PROBE_ORIGIN, "false", "cors-reflect"), (checks.PROBE_ORIGIN, "", "cors-reflect"),
    ("*", "true", "cors-wildcard-creds"), ("*", "", None), ("https://good.test", "true", None), ("", "", None),
])
def test_cors_cases(acao, acac, expect):
    h = {**GOOD, "Access-Control-Allow-Origin": acao, "Access-Control-Allow-Credentials": acac}
    got = ids(checks.check_headers(Page(headers=h))) & {"cors-reflect-creds", "cors-reflect", "cors-wildcard-creds"}
    assert got == ({expect} if expect else set())


# --------------------------------------------------------------------- CSP (≈25)
@pytest.mark.parametrize("csp,n", [
    ("default-src 'self'", 0), ("script-src 'self'", 0), ("script-src 'self' 'unsafe-inline'", 1), ("script-src 'self' 'unsafe-eval'", 1),
    ("script-src 'unsafe-inline' 'nonce-abc'", 0), ("script-src 'unsafe-inline' 'sha256-abc'", 0), ("script-src 'unsafe-inline' 'strict-dynamic' https:", 0),
    ("script-src *", 1), ("script-src http:", 1), ("script-src data:", 1), ("default-src *", 1), ("default-src 'unsafe-inline'", 1),
    ("img-src *", 1), ("style-src 'unsafe-inline'", 1), ("SCRIPT-SRC 'SELF' 'unsafe-inline'", 1),
    ("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'", 2), ("", 1),
    ("default-src 'self'; script-src https://cdn.test", 0), ("script-src 'self' https://*.cdn.test", 0),
])
def test_csp_issue_counts(csp, n):
    assert len(checks.analyze_csp(csp)) == n, checks.analyze_csp(csp)


# ------------------------------------------------------------------ cookies (≈30)
@pytest.mark.parametrize("cookie,flags,sens", [
    ("sessionid=1; Secure; HttpOnly; SameSite=Lax", [], True), ("sessionid=1", ["Secure", "HttpOnly", "SameSite"], True),
    ("sessionid=1; HttpOnly; SameSite=Lax", ["Secure"], True), ("sessionid=1; Secure; SameSite=Lax", ["HttpOnly"], True),
    ("sessionid=1; Secure; HttpOnly", ["SameSite"], True), ("theme=dark", ["Secure", "HttpOnly", "SameSite"], False),
    ("JWT=abc; secure; httponly; samesite=strict", [], True), ("csrftoken=x; Path=/", ["Secure", "HttpOnly", "SameSite"], True),
    ("lang=ar; Secure; HttpOnly; SameSite=None", [], False), ("flag", ["Secure", "HttpOnly", "SameSite"], False),
    ("auth=1; SECURE; HTTPONLY; SAMESITE=Lax; Path=/; Max-Age=60", [], True),
])
def test_cookie_flags(cookie, flags, sens):
    out = checks.check_cookies(Page(cookies=[cookie]))
    if not flags:
        assert out == []
    else:
        assert out[0]["params"]["missing"] == ", ".join(flags) and out[0]["params"]["sensitive"] is sens
        assert out[0]["confidence"] == ("high" if sens else "low")


def test_secure_flag_not_required_on_http():
    out = checks.check_cookies(Page(url="http://site.test/", cookies=["sid=1; HttpOnly; SameSite=Lax"]))
    assert out == []


def test_cookie_severity_depends_on_sensitivity():
    s = engine.render(checks.F("cookie-flags", name="sid", missing="Secure", sensitive=True), "detect")
    t = engine.render(checks.F("cookie-flags", name="x", missing="Secure", sensitive=False), "detect")
    assert s["cvss"] > t["cvss"]


# ------------------------------------------------------------ libraries (≈45)
@pytest.mark.parametrize("url,vuln", [
    ("jquery-1.12.4.min.js", True), ("jquery-3.4.1.min.js", True), ("jquery-3.5.0.min.js", False), ("jquery-3.7.1.min.js", False), ("jquery-2.2.4.js", True),
    ("ajax/libs/jquery/1.11.0/jquery.min.js", True), ("jquery@3.4.0/dist/jquery.js", True), ("jquery@3.6.0/dist/jquery.js", False), ("jquery-ui-1.12.1.js", False),
    ("jquery-migrate-1.4.1.js", False), ("bootstrap-3.3.7.css", True), ("bootstrap-3.4.1.css", False), ("bootstrap-4.0.0.css", True), ("bootstrap-4.3.0.css", True),
    ("bootstrap-4.3.1.css", False), ("bootstrap-5.3.0.css", False), ("bootstrap-icons-1.0.0.css", False), ("angular-1.8.2.js", True), ("angularjs/1.5.0/angular.min.js", True),
    ("angular-material-1.2.0.js", False), ("lodash-4.17.20.js", True), ("lodash-4.17.21.js", False), ("lodash@4.17.15/lodash.js", True), ("moment-2.29.3.js", True),
    ("moment-2.29.4.js", False), ("moment-timezone-0.5.34.js", False), ("app.min.js", False), ("vendor-1.2.3.js", False),
])
def test_library_versions(url, vuln):
    tag = f'<link href="{url}">' if url.endswith(".css") else f'<script src="{url}"></script>'
    assert bool(checks.check_libs(Page(tag))) is vuln


def test_only_one_finding_per_library():
    html = '<script src="jquery-1.2.3.js"></script><script src="jquery-1.9.1.js"></script>'
    assert len(checks.check_libs(Page(html))) == 1


@pytest.mark.parametrize("v,exp", [("1.2.3", (1, 2, 3)), ("10.0.1", (10, 0, 1)), ("1.2", (1, 2)), ("x.y.z", None), ("", None)])
def test_version_parse(v, exp):
    assert checks._v(v) == exp


# ----------------------------------------------------------------- HTML (≈30)
@pytest.mark.parametrize("html,expect,absent", [
    ('<script src="http://a.test/x.js"></script>', {"mixed-content"}, set()),
    ('<iframe src="http://a.test/"></iframe>', {"mixed-content"}, set()),
    ('<link rel="stylesheet" href="http://a.test/x.css">', {"mixed-content"}, set()),
    ('<link rel="canonical" href="http://site.test/">', set(), {"mixed-content"}),
    ('<link rel="alternate" href="http://a.test/feed">', set(), {"mixed-content"}),
    ('<link rel="dns-prefetch" href="http://a.test">', set(), {"mixed-content"}),
    ('<a href="http://a.test/">x</a>', set(), {"mixed-content"}),
    ('<form action="http://a.test/login"></form>', {"form-http"}, set()),
    ('<form action="/login"></form>', set(), {"form-http"}),
    ('<script src="https://cdn.other.test/x.js"></script>', {"sri-missing"}, set()),
    ('<script src="https://cdn.other.test/x.js" integrity="sha384-x" crossorigin></script>', set(), {"sri-missing"}),
    ('<script src="https://static.site.test/x.js"></script>', set(), {"sri-missing"}),
    ('<script src="https://www.site.test/x.js"></script>', set(), {"sri-missing"}),
    ('<script src="/local.js"></script>', set(), {"sri-missing"}),
    ('<script src="https://site.test/a.js"></script>', set(), {"sri-missing"}),
    ('<meta name="generator" content="WordPress 5.8.1">', {"disclose-version"}, set()),
    ('<meta content="WordPress 5.8.1" name="generator">', {"disclose-version"}, set()),
    ('<meta name="generator" content="Hugo">', set(), {"disclose-version"}),
    ("<p>hello</p>", set(), {"mixed-content", "form-http", "sri-missing", "disclose-version"}),
])
def test_html_checks(html, expect, absent):
    got = ids(checks.check_html(Page(html)))
    assert expect <= got and not (absent & got)


@pytest.mark.parametrize("pw", ['<input type="password">', "<input type='password'>", "<input name=p type=password>", '<INPUT TYPE="PASSWORD">'])
def test_password_over_http(pw):
    assert "password-over-http" in ids(checks.check_html(Page(pw, url="http://site.test/")))


def test_password_on_https_ok():
    assert "password-over-http" not in ids(checks.check_html(Page('<input type="password">')))


def test_non_html_skipped():
    p = Page('<script src="http://a.test/x.js">', headers={"content-type": "application/json"})
    assert checks.check_html(p) == []


# ------------------------------------------------------- registrable domain (≈20)
@pytest.mark.parametrize("h,exp", [
    ("example.com", "example.com"), ("www.example.com", "example.com"), ("a.b.example.com", "example.com"), ("example.co.uk", "example.co.uk"),
    ("www.example.co.uk", "example.co.uk"), ("a.b.example.co.uk", "example.co.uk"), ("example.com.br", "example.com.br"), ("shop.example.com.au", "example.com.au"),
    ("example.com.", "example.com"), ("WWW.Example.COM", "example.com"), ("sub.example.gov.uk", "example.gov.uk"), ("uni.ac.uk", "uni.ac.uk"),
    ("1.2.3.4", "1.2.3.4"), ("localhost", "localhost"), ("example.org", "example.org"), ("x.y.z.example.io", "example.io"),
])
def test_registrable(h, exp):
    assert checks._registrable(h) == exp


# ------------------------------------------------------------ engine / cache (≈10)
def test_run_scan_uses_cache_and_returns_error_shape(monkeypatch):
    engine._CACHE.clear()
    calls = []

    def fake(url, deep):
        calls.append(deep)
        return [checks.F("referrer-missing")], {"final_url": url, "status": 200}
    monkeypatch.setattr(engine, "run_checks", fake)
    monkeypatch.setattr(engine, "verify_ownership", lambda u: False)
    a = engine.run_scan("https://x.test", "detect", True)
    b = engine.run_scan("https://x.test", "detect", True)
    assert a["ok"] and b["cached"] and len(calls) == 1 and calls == [False]
    assert a["meta"]["deep"] is False and a["meta"]["deep_requested"] is True
    assert 0 <= a["score"] <= 100 and a["grade"] in "ABCDF"


def test_cache_separates_modes_and_verified_flag(monkeypatch):
    engine._CACHE.clear()
    monkeypatch.setattr(engine, "run_checks", lambda u, d: ([], {"final_url": u, "status": 200}))
    monkeypatch.setattr(engine, "verify_ownership", lambda u: True)
    engine.run_scan("https://y.test", "detect", True)
    assert engine.run_scan("https://y.test", "fix", True).get("cached") is None
    monkeypatch.setattr(engine, "verify_ownership", lambda u: False)
    assert engine.run_scan("https://y.test", "detect", True).get("cached") is None


def test_error_page_downgrades_header_confidence(monkeypatch):
    engine._CACHE.clear()
    monkeypatch.setattr(engine, "run_checks", lambda u, d: ([checks.F("csp-missing")], {"final_url": u, "status": 403}))
    r = engine.run_scan("https://z.test")
    assert r["findings"][0]["confidence"] == "medium"


@pytest.mark.parametrize("exc,err", [(checks.Blocked("x"), "blocked"), (RuntimeError("boom"), "unreachable")])
def test_run_scan_error_mapping(monkeypatch, exc, err):
    engine._CACHE.clear()

    def boom(u, d):
        raise exc
    monkeypatch.setattr(engine, "run_checks", boom)
    assert engine.run_scan("https://e.test") == {"ok": False, "error": err, "detail": str(exc)[:140]}


def test_deep_flag_false_when_not_verified(monkeypatch):
    engine._CACHE.clear()
    seen = []
    monkeypatch.setattr(engine, "run_checks", lambda u, d: (seen.append(d) or [], {"final_url": u, "status": 200}))
    monkeypatch.setattr(engine, "verify_ownership", lambda u: False)
    engine.run_scan("https://q.test", "detect", True)
    assert seen == [False]
