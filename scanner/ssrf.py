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


# ---- connect-time guard (closes the DNS-rebinding window between check and connect)
def safe_create_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, socket_options=None):
    host, port = address
    host = host.strip("[]")
    err = None
    for family, socktype, proto, _, sa in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
        if os.environ.get("APEXSEC_ALLOW_LOCAL") != "1" and _blocked_ip(sa[0]):
            err = OSError(f"blocked address {sa[0]}")
            continue
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            if socket_options:
                for opt in socket_options:
                    sock.setsockopt(*opt)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sa)
            return sock
        except OSError as e:
            err = e
            if sock is not None:
                sock.close()
    raise err or OSError("getaddrinfo returned empty list")


def install_guard():
    """Route every urllib3/requests connection through safe_create_connection."""
    import urllib3.util.connection as uc
    uc.create_connection = safe_create_connection
    try:
        import urllib3.connection as c
        c.connection.create_connection = safe_create_connection
    except Exception:
        pass
