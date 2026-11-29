# ApexSec WebScan

Non-intrusive website security scanner with **detection** and **remediation** (Arabic / English).

## What it checks
- **Transport:** TLS validity/expiry, legacy TLS 1.0/1.1, HTTP→HTTPS redirect
- **Headers:** HSTS, CSP (with weakness analysis), clickjacking, nosniff, referrer/permissions, CORS misconfig
- **Cookies:** Secure / HttpOnly / SameSite (severity depends on whether the cookie looks like a session)
- **Content:** mixed content, insecure forms, missing SRI, outdated jQuery/Bootstrap/AngularJS/Lodash/Moment
- **Email:** SPF / DMARC
- **Deep scan (after domain-ownership proof):** exposed `.env`/`.git`/backups, debug consoles, directory listing, API docs, risky HTTP methods

## Scoring
CVSS-style base score per finding × confidence → combined with rank discounts (worst issue counts fully):
`score = 100 · Π(1 − w_k · d_k)`, `w = cvss/10 · 0.6 · confidence`. See `scanner/engine.py`.
Report includes category scores, a prioritized fix roadmap and projected score after the top-3 fixes.

## Run locally
```
pip install -r requirements.txt
python app.py        # http://localhost:5000
python -m unittest tests.test_engine
```

## Deploy
Render: `render.yaml` included (set `SECRET_KEY`). Start command: `gunicorn app:app --timeout 120 --workers 2 --threads 4`.

## Safety
SSRF guard on every request and redirect hop, rate limiting, ownership verification for deep checks.
`APEXSEC_ALLOW_LOCAL=1` disables the SSRF guard for local tests only — never set it in production.
Only scan sites you own or are authorized to test.
