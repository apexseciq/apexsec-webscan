"""Safe HTTP fetching: SSRF re-check on EVERY redirect hop, capped body size."""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urljoin

import requests

from .ssrf import install_guard, is_safe_url

install_guard()

UA = "ApexSec-WebScan/2.0 (+authorized security self-assessment)"
MAX_BYTES = 512 * 1024


class Blocked(Exception):
    pass


@dataclass
class Fetched:
    url: str
    status: int
    headers: dict
    set_cookies: list
    body: bytes
    chain: list = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="ignore")


def new_session() -> requests.Session:
    s = requests.Session()
    s.headers["User-Agent"] = UA
    return s


def fetch(sess, url, method="GET", headers=None, max_redirects=5, timeout=8,
          follow=True) -> Fetched:
    chain = []
    for _ in range(max_redirects + 1):
        ok, reason = is_safe_url(url)
        if not ok:
            raise Blocked(reason)
        r = sess.request(method, url, headers=headers, timeout=timeout,
                         allow_redirects=False, stream=True)
        chain.append((url, r.status_code))
        loc = r.headers.get("Location")
        if follow and r.is_redirect and loc:
            url = urljoin(url, loc)
            r.close()
            continue
        body = b""
        if method != "HEAD":
            try:
                body = r.raw.read(MAX_BYTES, decode_content=True)
            except Exception:
                body = b""
        try:
            cookies = r.raw.headers.getlist("Set-Cookie")
        except Exception:
            cookies = []
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        r.close()
        return Fetched(url, r.status_code, hdrs, cookies, body, chain)
    raise Blocked("too many redirects")
