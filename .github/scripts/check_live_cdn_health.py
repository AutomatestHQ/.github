#!/usr/bin/env python3
"""SSRF-safe live CDN HTTP-200, MIME, payload, and profile link health verifier."""
from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import sys
import time
import urllib.parse
import xml.parsers.expat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

# Pinned external CDN PNGs (Gmail signatures, JSON-LD Organization.logo) mirrored from check_brand_assets.py.
PINNED_CDN_ASSETS: dict[str, str] = {
    "sig-mark-128.png": "dc3425e7a87ed04195ffd4eeb9b94c898897807fb9795d964ec3c1da3008bd3c",
    "sig-mark-64.png": "c8ae1b5392bda4cf2a35fc1c49c7bed495025a46b77ef365f9b95ce075ba3a31",
    "sig-banner-960x192.png": "bd2d9ea21a9afa8a987be8880544479783b85f71d27e5495bf2f27e681b58e00",
    "sig-banner-480x96.png": "79ef1c821825259c60fdeae8a1b2f13cb52a4393038ae09e67a2ccacc549c957",
    "automatest-master-profile-1440.png": "d9458841ba8c811cad83674cdb56437f5a95fb692468206725b934467a5ab9df",
}

CDN_BASE_PREFIX = "https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/"
CDN_PATH_PREFIX = "/AutomatestHQ/.github/main/profile/assets/"

CDN_ALLOWED_HOSTS: frozenset[str] = frozenset({"raw.githubusercontent.com"})
REPO_DOCS_ALLOWED_HOSTS: frozenset[str] = frozenset({
    "github.com",
    "raw.githubusercontent.com",
    "www.automatest.org",
    "docs.automatest.org",
    "automatesthq.github.io",
    "shafthq.github.io",
})
# External social/badge hosts present in profile/README.md that enforce anti-bot walls (999/403)
# or are validated statically by check_brand_assets.py; any host outside both sets fails closed.
KNOWN_NON_PROBED_EXTERNAL_HOSTS: frozenset[str] = frozenset({
    "img.shields.io",
    "www.linkedin.com",
    "www.facebook.com",
})

EXPECTED_MIME_BY_EXT: dict[str, frozenset[str]] = {
    ".png": frozenset({"image/png"}),
    ".svg": frozenset({"image/svg+xml"}),
    ".gif": frozenset({"image/gif"}),
}

REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")

MAX_CDN_BODY_BYTES = 5 * 1024 * 1024
MAX_LINK_BODY_BYTES = 64 * 1024
DEFAULT_TIMEOUT_S = 10.0
MAX_TIMEOUT_S = 60.0
DEFAULT_MAX_REDIRECTS = 5
USER_AGENT = "AutomatestHQ-CDN-Health-Probe/1.0 (+https://github.com/AutomatestHQ/.github)"

_URL_IN_DOC_RE = re.compile(r"https?://[^\s\"'<>`)\]]+", re.IGNORECASE)
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_GIF_SIGS = (b"GIF87a", b"GIF89a")


class _UnsafeSVGError(ValueError):
    """Raised when an SVG payload contains DOCTYPE/ENTITY declarations."""


class SSRFBlockedError(ValueError):
    """Raised when a target URL or redirect hop violates SSRF safety policy."""


@dataclass(frozen=True)
class ProbeResult:
    url: str
    kind: str  # "cdn" or "link"
    ok: bool
    status: int | None
    content_type: str | None
    payload_bytes: int
    final_url: str | None
    error: str | None = None
    sha256: str | None = None


def _has_parent_symlink(path: Path, root: Path) -> bool:
    cur = path
    while True:
        if cur.is_symlink():
            return True
        if cur == root or cur.parent == cur:
            return False
        cur = cur.parent


def _read_contained_text(path: Path, root: Path, label: str) -> tuple[str | None, str | None]:
    root_res = root.resolve()
    if _has_parent_symlink(path, root):
        return None, f"{label}: symlink is not allowed"
    if not path.is_file():
        return None, f"{label}: missing required file"
    if not path.resolve().is_relative_to(root_res):
        return None, f"{label}: path escapes repository root"
    try:
        return path.read_text(encoding="utf-8"), None
    except (OSError, UnicodeDecodeError) as exc:
        return None, f"{label}: unreadable UTF-8 ({exc})"


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _NAT64_WELL_KNOWN or ip in _NAT64_LOCAL:
            return True
        if ip.ipv4_mapped is not None and _is_forbidden_ip(str(ip.ipv4_mapped)):
            return True
        if ip.sixtofour is not None and _is_forbidden_ip(str(ip.sixtofour)):
            return True
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            if _is_forbidden_ip(str(server_ip)) or _is_forbidden_ip(str(client_ip)):
                return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def _normalize_host(hostname: str | None) -> str:
    if not hostname:
        return ""
    return hostname.rstrip(".").lower()


def validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError(f"timeout must be a positive number, got {timeout!r}")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT_S:
        raise ValueError(f"timeout must be finite in (0, {MAX_TIMEOUT_S}], got {timeout!r}")
    return val


def validate_url_policy(
    url: str,
    *,
    allowed_hosts: frozenset[str],
    require_cdn_prefix: bool = False,
    allow_loopback_http: bool = False,
    allowed_ports: frozenset[int] | None = None,
) -> tuple[urllib.parse.SplitResult, str, int]:
    """Validate URL syntax, scheme, host allowlist, port, and CDN path invariants before any network I/O."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("empty URL")
    if _CTRL_CHAR_RE.search(url) or any(ch.isspace() for ch in url):
        raise SSRFBlockedError(f"URL contains control characters or whitespace: {url!r}")

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise SSRFBlockedError(f"malformed URL {url!r}: {exc}") from exc
    scheme = parsed.scheme.lower()
    if allow_loopback_http:
        if scheme not in {"http", "https"}:
            raise SSRFBlockedError(f"forbidden URL scheme {scheme!r} for {url!r}")
    else:
        if scheme != "https":
            raise SSRFBlockedError(f"forbidden non-https scheme {scheme!r} for {url!r}")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError(f"userinfo credentials forbidden in URL: {url!r}")

    host = _normalize_host(parsed.hostname)
    if not host:
        raise SSRFBlockedError(f"missing hostname in URL: {url!r}")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError(f"invalid port in URL {url!r}: {exc}") from exc

    default_port = 443 if scheme == "https" else 80
    port = explicit_port if explicit_port is not None else default_port

    if allow_loopback_http:
        if allowed_ports is not None and port not in allowed_ports:
            raise SSRFBlockedError(f"port {port} not in allowed test ports {sorted(allowed_ports)}")
    else:
        if explicit_port is not None and explicit_port != 443:
            raise SSRFBlockedError(f"non-default HTTPS port {explicit_port} forbidden for {url!r}")

    if host not in allowed_hosts:
        raise SSRFBlockedError(f"host {host!r} not in allowlist {sorted(allowed_hosts)}")

    if not allow_loopback_http:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise SSRFBlockedError(f"literal IP address host {host!r} forbidden in live mode")

    if require_cdn_prefix:
        path = parsed.path or ""
        if "\\" in path or "//" in path or path.endswith("/"):
            raise SSRFBlockedError(f"non-canonical CDN path {path!r}")
        decoded = urllib.parse.unquote(path)
        segs = decoded.split("/")
        if "%" in path or "\\" in decoded or "\x00" in decoded or ".." in segs or "." in segs:
            raise SSRFBlockedError(f"path traversal or encoded segment forbidden in CDN path {path!r}")
        if not path.startswith(CDN_PATH_PREFIX) or len(path) <= len(CDN_PATH_PREFIX):
            raise SSRFBlockedError(f"CDN path {path!r} outside required prefix {CDN_PATH_PREFIX!r}")
        ext = Path(path).suffix.lower()
        if ext not in EXPECTED_MIME_BY_EXT:
            raise SSRFBlockedError(
                f"unsupported CDN asset extension {ext!r} in {path!r} (expected {sorted(EXPECTED_MIME_BY_EXT)})"
            )

    return parsed, host, port


def resolve_and_validate_ip(
    host: str,
    port: int,
    *,
    allow_loopback: bool = False,
    resolver: Callable[..., list[Any]] | None = None,
) -> str:
    """Resolve hostname via DNS and validate every returned address against SSRF IP blocks."""
    resolve_fn = resolver or socket.getaddrinfo
    try:
        infos = resolve_fn(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {host!r}: {exc}") from exc
    if not infos:
        raise SSRFBlockedError(f"DNS returned no addresses for {host!r}")

    validated_ips: list[str] = []
    for family, _, _, _, sockaddr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        ip_str = str(sockaddr[0])
        if allow_loopback:
            ip_obj = ipaddress.ip_address(ip_str)
            if not ip_obj.is_loopback:
                raise SSRFBlockedError(f"test loopback mode forbids non-loopback IP {ip_str!r} for {host!r}")
            validated_ips.append(ip_str)
        else:
            if _is_forbidden_ip(ip_str):
                raise SSRFBlockedError(f"resolved forbidden private/reserved IP {ip_str!r} for {host!r}")
            validated_ips.append(ip_str)

    if not validated_ips:
        raise SSRFBlockedError(f"no valid IPv4/IPv6 addresses resolved for {host!r}")
    return validated_ips[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated IP while verifying TLS SNI + cert for logical host."""

    def __init__(
        self,
        pinned_ip: str,
        logical_host: str,
        port: int,
        *,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(logical_host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._logical_host = logical_host

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._logical_host)
        except Exception:
            raw_sock.close()
            raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection restricted to explicit local mock-server tests dialing a pre-validated loopback IP."""

    def __init__(self, pinned_ip: str, logical_host: str, port: int, *, timeout: float) -> None:
        super().__init__(logical_host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


def _read_bounded(
    resp: http.client.HTTPResponse,
    limit: int,
    *,
    conn_sock: socket.socket | None,
    deadline: float,
) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("total response read deadline exceeded")
        if conn_sock is not None:
            conn_sock.settimeout(remaining)
        want = min(16384, limit - total + 1)
        if want <= 0:
            truncated = True
            break
        chunk = resp.read(want)
        if not chunk:
            break
        if total + len(chunk) > limit:
            chunks.append(chunk[: limit - total])
            total = limit
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), truncated


def _single_hop_request(
    parsed: urllib.parse.SplitResult,
    host: str,
    port: int,
    pinned_ip: str,
    *,
    method: str,
    timeout: float,
    max_body_bytes: int,
    allow_loopback_http: bool,
) -> tuple[int, dict[str, list[str]], bytes, bool]:
    deadline = time.monotonic() + timeout
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    scheme = parsed.scheme.lower()
    if scheme == "https":
        ctx = ssl.create_default_context()
        conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
            pinned_ip, host, port, timeout=timeout, context=ctx
        )
    elif scheme == "http" and allow_loopback_http:
        conn = _PinnedHTTPConnection(pinned_ip, host, port, timeout=timeout)
    else:
        raise SSRFBlockedError(f"refused non-HTTPS connection for {host!r}")

    headers = {
        "Host": f"{host}:{port}" if parsed.port is not None else host,
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }
    try:
        conn.request(method, target, headers=headers)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request deadline exceeded")
        if conn.sock is not None:
            conn.sock.settimeout(remaining)
        resp = conn.getresponse()
        status = int(resp.status)
        resp_headers: dict[str, list[str]] = {}
        for k, v in resp.getheaders():
            resp_headers.setdefault(k.lower(), []).append(v)
        if method == "HEAD":
            body, truncated = b"", False
        else:
            body, truncated = _read_bounded(resp, max_body_bytes, conn_sock=conn.sock, deadline=deadline)
        return status, resp_headers, body, truncated
    finally:
        conn.close()


def _single_header(headers: dict[str, list[str]], name: str) -> tuple[str | None, str | None]:
    vals = headers.get(name, [])
    if not vals:
        return None, None
    norm = [v.strip() for v in vals]
    if len(set(norm)) > 1:
        return None, f"conflicting duplicate {name!r} headers: {norm!r}"
    return norm[0], None


def _normalize_content_type(raw_ct: str | None) -> str:
    if not raw_ct:
        return ""
    return raw_ct.split(";", 1)[0].strip().lower()


def _verify_asset_magic(ext: str, payload: bytes) -> str | None:
    if not payload:
        return "empty payload (0 bytes)"
    if ext == ".png":
        if not payload.startswith(_PNG_SIG):
            return "payload missing PNG signature header"
    elif ext == ".gif":
        if not payload.startswith(_GIF_SIGS):
            return "payload missing GIF87a/GIF89a header"
    elif ext == ".svg":
        root_tag: list[str] = []

        def _reject_dtd(*_args: object) -> None:
            raise _UnsafeSVGError("SVG payload contains forbidden DOCTYPE/ENTITY declaration")

        def _start_elem(name: str, _attrs: dict[str, str]) -> None:
            if not root_tag:
                root_tag.append(name)

        parser = xml.parsers.expat.ParserCreate(namespace_separator=" ")
        parser.StartDoctypeDeclHandler = _reject_dtd
        parser.EntityDeclHandler = _reject_dtd
        parser.UnparsedEntityDeclHandler = _reject_dtd
        parser.ExternalEntityRefHandler = lambda *_a: (_reject_dtd(), 0)[1]
        parser.StartElementHandler = _start_elem
        try:
            parser.Parse(payload, True)
        except _UnsafeSVGError as exc:
            return str(exc)
        except xml.parsers.expat.ExpatError as exc:
            return f"SVG payload is not valid XML ({exc})"
        if not root_tag or root_tag[0] not in ("http://www.w3.org/2000/svg svg", "svg"):
            found = root_tag[0] if root_tag else None
            return f"SVG payload root element {found!r} is not <svg>"
    else:
        return f"unsupported CDN asset extension {ext!r}"
    return None


def probe_url(
    url: str,
    *,
    kind: str,
    allowed_hosts: frozenset[str],
    require_cdn_prefix: bool = False,
    expected_ext: str | None = None,
    expected_sha256: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    allow_loopback_http: bool = False,
    allowed_ports: frozenset[int] | None = None,
    resolver: Callable[..., list[Any]] | None = None,
    retries: int = 0,
) -> ProbeResult:
    """Execute an SSRF-safe HTTP/HTTPS probe with manual hop-by-hop redirect validation."""
    try:
        safe_timeout = validate_timeout(timeout)
    except ValueError as exc:
        return ProbeResult(url, kind, False, None, None, 0, url, f"invalid timeout: {exc}")

    last_result: ProbeResult | None = None
    attempts = max(1, retries + 1)
    for attempt in range(attempts):
        result = _probe_url_once(
            url,
            kind=kind,
            allowed_hosts=allowed_hosts,
            require_cdn_prefix=require_cdn_prefix,
            expected_ext=expected_ext,
            expected_sha256=expected_sha256,
            timeout=safe_timeout,
            max_redirects=max_redirects,
            allow_loopback_http=allow_loopback_http,
            allowed_ports=allowed_ports,
            resolver=resolver,
        )
        last_result = result
        if result.ok:
            return result
        # Never retry SSRF blocks or deterministic 4xx/MIME/SHA failures.
        retryable = (
            result.error is not None
            and not result.error.startswith("SSRF_BLOCKED:")
            and (result.status is None or result.status >= 500 or result.status == 429)
        )
        if not retryable or attempt + 1 >= attempts:
            return result
        time.sleep(0.5 * (attempt + 1))
    assert last_result is not None
    return last_result


def _probe_url_once(
    url: str,
    *,
    kind: str,
    allowed_hosts: frozenset[str],
    require_cdn_prefix: bool,
    expected_ext: str | None,
    expected_sha256: str | None,
    timeout: float,
    max_redirects: int,
    allow_loopback_http: bool,
    allowed_ports: frozenset[int] | None,
    resolver: Callable[..., list[Any]] | None,
) -> ProbeResult:
    current_url = urllib.parse.urldefrag(url)[0]
    visited: set[str] = set()
    max_body = MAX_CDN_BODY_BYTES if kind == "cdn" else MAX_LINK_BODY_BYTES

    for hop in range(max_redirects + 1):
        if current_url in visited:
            return ProbeResult(url, kind, False, None, None, 0, current_url, f"redirect loop detected at {current_url}")
        visited.add(current_url)

        try:
            parsed, host, port = validate_url_policy(
                current_url,
                allowed_hosts=allowed_hosts,
                require_cdn_prefix=require_cdn_prefix if hop == 0 else False,
                allow_loopback_http=allow_loopback_http,
                allowed_ports=allowed_ports,
            )
            pinned_ip = resolve_and_validate_ip(
                host, port, allow_loopback=allow_loopback_http, resolver=resolver
            )
        except SSRFBlockedError as exc:
            return ProbeResult(url, kind, False, None, None, 0, current_url, f"SSRF_BLOCKED: {exc}")

        try:
            method = "GET" if kind == "cdn" else "HEAD"
            status, headers, body, truncated = _single_hop_request(
                parsed,
                host,
                port,
                pinned_ip,
                method=method,
                timeout=timeout,
                max_body_bytes=max_body,
                allow_loopback_http=allow_loopback_http,
            )
            # Some static/doc hosts return 405 Method Not Allowed for HEAD; fall back to bounded GET.
            if kind == "link" and status == 405:
                status, headers, body, truncated = _single_hop_request(
                    parsed,
                    host,
                    port,
                    pinned_ip,
                    method="GET",
                    timeout=timeout,
                    max_body_bytes=max_body,
                    allow_loopback_http=allow_loopback_http,
                )
        except (OSError, TimeoutError, http.client.HTTPException, ssl.SSLError) as exc:
            return ProbeResult(url, kind, False, None, None, 0, current_url, f"request failed: {exc}")

        raw_ct, ct_err = _single_header(headers, "content-type")
        if ct_err is not None:
            return ProbeResult(url, kind, False, status, None, len(body), current_url, ct_err)
        content_type = _normalize_content_type(raw_ct)

        if status in REDIRECT_STATUSES:
            if kind == "cdn":
                return ProbeResult(
                    url,
                    kind,
                    False,
                    status,
                    content_type,
                    len(body),
                    current_url,
                    f"CDN asset returned HTTP {status} redirect instead of direct HTTP 200",
                )
            loc_raw, loc_err = _single_header(headers, "location")
            if loc_err is not None:
                return ProbeResult(url, kind, False, status, content_type, len(body), current_url, loc_err)
            loc = (loc_raw or "").strip()
            if not loc:
                return ProbeResult(
                    url, kind, False, status, content_type, len(body), current_url, f"HTTP {status} missing Location header"
                )
            next_url = urllib.parse.urldefrag(urllib.parse.urljoin(current_url, loc))[0]
            if hop >= max_redirects:
                return ProbeResult(
                    url,
                    kind,
                    False,
                    status,
                    content_type,
                    len(body),
                    next_url,
                    f"exceeded max redirects ({max_redirects})",
                )
            current_url = next_url
            continue

        if status != 200:
            return ProbeResult(
                url,
                kind,
                False,
                status,
                content_type,
                len(body),
                current_url,
                f"unexpected HTTP status {status} (expected 200)",
            )

        if kind == "cdn":
            if truncated:
                return ProbeResult(
                    url,
                    kind,
                    False,
                    status,
                    content_type,
                    len(body),
                    current_url,
                    f"payload exceeded max safe read limit ({MAX_CDN_BODY_BYTES} bytes)",
                )
            if len(body) == 0:
                return ProbeResult(
                    url, kind, False, status, content_type, 0, current_url, "CDN asset returned empty 0-byte payload"
                )
            ext = (expected_ext or Path(parsed.path).suffix).lower()
            allowed_mimes = EXPECTED_MIME_BY_EXT.get(ext)
            if not allowed_mimes:
                return ProbeResult(
                    url,
                    kind,
                    False,
                    status,
                    content_type,
                    len(body),
                    current_url,
                    f"unsupported CDN asset extension {ext!r}",
                )
            if content_type not in allowed_mimes:
                return ProbeResult(
                    url,
                    kind,
                    False,
                    status,
                    content_type,
                    len(body),
                    current_url,
                    f"unexpected Content-Type {content_type!r} for {ext} (expected {sorted(allowed_mimes)})",
                )
            magic_err = _verify_asset_magic(ext, body)
            if magic_err is not None:
                return ProbeResult(url, kind, False, status, content_type, len(body), current_url, magic_err)
            digest = hashlib.sha256(body).hexdigest()
            if expected_sha256 is not None and digest.lower() != expected_sha256.lower():
                return ProbeResult(
                    url,
                    kind,
                    False,
                    status,
                    content_type,
                    len(body),
                    current_url,
                    f"SHA-256 mismatch ({digest[:12]} != {expected_sha256[:12]})",
                    sha256=digest,
                )
            return ProbeResult(url, kind, True, status, content_type, len(body), current_url, None, sha256=digest)

        return ProbeResult(url, kind, True, status, content_type, len(body), current_url, None)

    return ProbeResult(url, kind, False, None, None, 0, current_url, f"exceeded max redirects ({max_redirects})")


def _strip_url_punctuation(raw: str) -> str:
    return raw.rstrip(".,;:!?")


def extract_profile_targets(root: Path) -> tuple[list[tuple[str, str | None]], list[str], list[str]]:
    """Extract (cdn_targets_with_optional_sha, repo_doc_links, policy_errors) from repo files."""
    root = root.resolve()
    errors: list[str] = []
    cdn_map: dict[str, str | None] = {}
    link_set: set[str] = set()

    # 1. All pinned external CDN PNG assets (Gmail signatures, JSON-LD Organization.logo).
    for fname, sha in sorted(PINNED_CDN_ASSETS.items()):
        cdn_map[f"{CDN_BASE_PREFIX}{fname}"] = sha

    # Optional SHA map from profile/assets/asset-manifest.json for referenced SVGs/GIFs/PNGs.
    manifest_shas: dict[str, str] = {}
    manifest_text, m_err = _read_contained_text(
        root / "profile" / "assets" / "asset-manifest.json", root, "profile/assets/asset-manifest.json"
    )
    if m_err is not None or manifest_text is None:
        errors.append(m_err or "profile/assets/asset-manifest.json: unreadable")
    else:
        try:
            mdata = json.loads(manifest_text)
        except ValueError as exc:
            errors.append(f"profile/assets/asset-manifest.json: invalid JSON ({exc})")
        else:
            if not isinstance(mdata, dict) or not isinstance(mdata.get("assets"), list):
                errors.append("profile/assets/asset-manifest.json: root must be a JSON object with 'assets' list")
            else:
                for item in mdata["assets"]:
                    if isinstance(item, dict) and isinstance(item.get("path"), str) and isinstance(item.get("sha256"), str):
                        manifest_shas[item["path"]] = item["sha256"]

    # 2. Extract all URLs from profile/README.md.
    readme_text, r_err = _read_contained_text(root / "profile" / "README.md", root, "profile/README.md")
    if r_err is not None or readme_text is None:
        errors.append(r_err or "profile/README.md: unreadable")
    else:
        for m in _URL_IN_DOC_RE.finditer(readme_text):
            raw_url = _strip_url_punctuation(m.group(0))
            try:
                clean_url = urllib.parse.urldefrag(raw_url)[0]
                parsed = urllib.parse.urlsplit(clean_url)
            except ValueError as exc:
                errors.append(f"profile/README.md: malformed URL {raw_url!r} ({exc})")
                continue
            host = _normalize_host(parsed.hostname)
            if parsed.scheme.lower() != "https":
                errors.append(f"profile/README.md: non-HTTPS URL {clean_url!r}")
                continue
            if host == "raw.githubusercontent.com" and parsed.path.startswith(CDN_PATH_PREFIX):
                try:
                    validate_url_policy(clean_url, allowed_hosts=CDN_ALLOWED_HOSTS, require_cdn_prefix=True)
                except SSRFBlockedError as exc:
                    errors.append(f"profile/README.md: invalid CDN URL {clean_url!r} ({exc})")
                    continue
                rel = parsed.path[len(CDN_PATH_PREFIX) :]
                cdn_map.setdefault(clean_url, manifest_shas.get(rel))
            elif host in REPO_DOCS_ALLOWED_HOSTS:
                try:
                    validate_url_policy(clean_url, allowed_hosts=REPO_DOCS_ALLOWED_HOSTS)
                except SSRFBlockedError as exc:
                    errors.append(f"profile/README.md: invalid link URL {clean_url!r} ({exc})")
                    continue
                link_set.add(clean_url)
            elif host in KNOWN_NON_PROBED_EXTERNAL_HOSTS:
                try:
                    validate_url_policy(clean_url, allowed_hosts=KNOWN_NON_PROBED_EXTERNAL_HOSTS)
                except SSRFBlockedError as exc:
                    errors.append(f"profile/README.md: invalid external URL {clean_url!r} ({exc})")
                continue
            else:
                errors.append(f"profile/README.md: unallowlisted external host {host!r} in URL {clean_url!r}")

    # 3. Also extract canonical repo/docs/asset URLs from profile/catalog.json when present.
    catalog_path = root / "profile" / "catalog.json"
    if catalog_path.exists() or catalog_path.is_symlink():
        cat_text, c_err = _read_contained_text(catalog_path, root, "profile/catalog.json")
        if c_err is not None or cat_text is None:
            errors.append(c_err or "profile/catalog.json: unreadable")
        else:
            try:
                catalog = json.loads(cat_text)
            except ValueError as exc:
                errors.append(f"profile/catalog.json: invalid JSON ({exc})")
            else:
                if not isinstance(catalog, dict) or not isinstance(catalog.get("products"), list):
                    errors.append("profile/catalog.json: root must be a JSON object with 'products' list")
                else:
                    for prod in catalog["products"]:
                        if not isinstance(prod, dict):
                            continue
                        for key in ("repoUrl", "docsUrl"):
                            val = prod.get(key)
                            if isinstance(val, str) and val:
                                try:
                                    clean = urllib.parse.urldefrag(val)[0]
                                    validate_url_policy(clean, allowed_hosts=REPO_DOCS_ALLOWED_HOSTS)
                                except (ValueError, SSRFBlockedError) as exc:
                                    errors.append(f"profile/catalog.json: invalid {key} {val!r} ({exc})")
                                else:
                                    link_set.add(clean)
                        for extra in prod.get("extraUrls", []) or []:
                            if isinstance(extra, str) and extra:
                                try:
                                    clean = urllib.parse.urldefrag(extra)[0]
                                    validate_url_policy(clean, allowed_hosts=REPO_DOCS_ALLOWED_HOSTS)
                                except (ValueError, SSRFBlockedError) as exc:
                                    errors.append(f"profile/catalog.json: invalid extraUrl {extra!r} ({exc})")
                                else:
                                    link_set.add(clean)
                        for asset_key in ("lockupLight", "lockupDark", "heroLight", "heroDark"):
                            rel = prod.get(asset_key)
                            if isinstance(rel, str) and rel:
                                if "?" in rel or "#" in rel:
                                    errors.append(f"profile/catalog.json: query/fragment forbidden in {asset_key} {rel!r}")
                                    continue
                                cdn_url = f"{CDN_BASE_PREFIX}{rel}"
                                try:
                                    validate_url_policy(cdn_url, allowed_hosts=CDN_ALLOWED_HOSTS, require_cdn_prefix=True)
                                except SSRFBlockedError as exc:
                                    errors.append(f"profile/catalog.json: invalid {asset_key} {rel!r} ({exc})")
                                else:
                                    cdn_map.setdefault(cdn_url, manifest_shas.get(rel))

    return sorted(cdn_map.items()), sorted(link_set), errors


def run_live_health_check(
    root: Path,
    *,
    mode: str = "all",
    timeout: float = DEFAULT_TIMEOUT_S,
    verify_sha256: bool = False,
    retries: int = 1,
) -> tuple[list[ProbeResult], list[str]]:
    try:
        safe_timeout = validate_timeout(timeout)
    except ValueError as exc:
        return [], [f"invalid timeout: {exc}"]

    cdn_targets, link_targets, policy_errors = extract_profile_targets(root)
    results: list[ProbeResult] = []
    failures = list(policy_errors)

    if mode in ("all", "cdn"):
        for url, sha in cdn_targets:
            if verify_sha256 and sha is None:
                res = ProbeResult(
                    url, "cdn", False, None, None, 0, url, "missing expected SHA-256 in pinned map / asset-manifest.json"
                )
                results.append(res)
                failures.append(f"CDN {url}: {res.error}")
                continue
            res = probe_url(
                url,
                kind="cdn",
                allowed_hosts=CDN_ALLOWED_HOSTS,
                require_cdn_prefix=True,
                expected_sha256=sha if verify_sha256 else None,
                timeout=safe_timeout,
                retries=retries,
            )
            results.append(res)
            if not res.ok:
                failures.append(f"CDN {url}: {res.error}")

    if mode in ("all", "links"):
        for url in link_targets:
            res = probe_url(
                url,
                kind="link",
                allowed_hosts=REPO_DOCS_ALLOWED_HOSTS,
                require_cdn_prefix=False,
                timeout=safe_timeout,
                retries=retries,
            )
            results.append(res)
            if not res.ok:
                failures.append(f"LINK {url}: {res.error}")

    return results, failures


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--mode", choices=("all", "cdn", "links"), default="all")
    ap.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)
    ap.add_argument("--verify-sha256", action="store_true", help="Verify downloaded CDN asset bytes match pinned/manifest SHA-256.")
    ap.add_argument("--retries", type=int, default=1)
    ap.add_argument("--json", action="store_true", help="Emit structured JSON summary.")
    args = ap.parse_args()

    try:
        validate_timeout(args.timeout)
    except ValueError as exc:
        print(f"CDN_HEALTH_FAIL: {exc}", file=sys.stderr)
        return 1

    results, failures = run_live_health_check(
        args.root,
        mode=args.mode,
        timeout=args.timeout,
        verify_sha256=args.verify_sha256,
        retries=max(0, args.retries),
    )

    if args.json:
        payload = {
            "ok": not failures,
            "total": len(results),
            "passed": sum(1 for r in results if r.ok),
            "failed": len(failures),
            "failures": failures,
            "results": [
                {
                    "url": r.url,
                    "kind": r.kind,
                    "ok": r.ok,
                    "status": r.status,
                    "contentType": r.content_type,
                    "payloadBytes": r.payload_bytes,
                    "finalUrl": r.final_url,
                    "error": r.error,
                }
                for r in results
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        if failures:
            print(f"CDN_HEALTH_FAIL ({len(failures)} failures across {len(results)} probes):", file=sys.stderr)
            for err in failures:
                print(f"  - {err}", file=sys.stderr)
        else:
            print(f"CDN_HEALTH_PASS: {len(results)}/{len(results)} live CDN assets and profile links verified HTTP 200.")

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
