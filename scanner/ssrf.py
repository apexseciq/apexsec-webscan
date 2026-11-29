"""SSRF guard — block scanning of private / internal / cloud-metadata hosts.

Every target URL AND every redirect hop must pass is_safe_url() before any
request is made.
Set APEXSEC_ALLOW_LOCAL=1 ONLY for local development tests (never in production).
"""
from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlparse


def _blocked_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return (a.is_loopback or a.is_link_local or a.is_private or a.is_reserved
            or a.is_multicast or a.is_unspecified
            or a in ipaddress.ip_network("100.64.0.0/10"))


def is_safe_url(url: str) -> tuple[bool, str]:
    if os.environ.get("APEXSEC_ALLOW_LOCAL") == "1":
        return True, "dev-bypass"
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        return False, f"unsupported scheme: {p.scheme or 'none'}"
    host = p.hostname
    if not host:
        return False, "missing host"
    if p.username or p.password:
        return False, "credentials in URL not allowed"
    if p.port and p.port not in (80, 443, 8080, 8443):
        return False, f"port {p.port} not allowed"
    if host.lower() in ("localhost", "metadata", "metadata.google.internal"):
        return False, "internal hostname blocked"
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False, "host does not resolve"
    for info in infos:
        if _blocked_ip(info[4][0]):
            return False, f"resolves to internal address ({info[4][0]})"
    return True, "ok"
