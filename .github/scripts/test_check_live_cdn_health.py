#!/usr/bin/env python3
"""Local HTTP mock-server E2E & SSRF-adversarial tests for .github/scripts/check_live_cdn_health.py."""
from __future__ import annotations

import hashlib
import http.server
import importlib.util
import socket
import sys
import threading
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "check_live_cdn_health.py"
REPO_ROOT = SCRIPT_PATH.parents[2]

spec = importlib.util.spec_from_file_location("check_live_cdn_health", SCRIPT_PATH)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

VALID_PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
VALID_SVG = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"></svg>'
VALID_GIF = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;"


class _MockCDNHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    slow_release: threading.Event = threading.Event()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send(self, code: int, body: bytes = b"", headers: dict[str, str] | None = None, head_only: bool = False) -> None:
        self.send_response(code)
        hdrs = dict(headers or {})
        hdrs.setdefault("Content-Length", str(len(body)))
        hdrs.setdefault("Connection", "close")
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.end_headers()
        if not head_only and body:
            self.wfile.write(body)

    def do_HEAD(self) -> None:
        self._dispatch(head_only=True)

    def do_GET(self) -> None:
        self._dispatch(head_only=False)

    def _dispatch(self, *, head_only: bool) -> None:
        p = self.path
        cdn = mod.CDN_PATH_PREFIX
        if p == f"{cdn}ok.png":
            self._send(200, VALID_PNG, {"Content-Type": "image/png"}, head_only=head_only)
        elif p == f"{cdn}ok.svg":
            self._send(200, VALID_SVG, {"Content-Type": "image/svg+xml; charset=utf-8"}, head_only=head_only)
        elif p == f"{cdn}ok.gif":
            self._send(200, VALID_GIF, {"Content-Type": "image/gif"}, head_only=head_only)
        elif p == f"{cdn}empty.png":
            self._send(200, b"", {"Content-Type": "image/png"}, head_only=head_only)
        elif p == f"{cdn}wrong-mime.png":
            self._send(200, VALID_PNG, {"Content-Type": "text/html; charset=utf-8"}, head_only=head_only)
        elif p == f"{cdn}spoof-magic.png":
            self._send(200, b"<html>not a png</html>", {"Content-Type": "image/png"}, head_only=head_only)
        elif p == f"{cdn}spoof-svg-comment.svg":
            self._send(200, b"<html><!-- <svg --></html>", {"Content-Type": "image/svg+xml"}, head_only=head_only)
        elif p == f"{cdn}spoof-svg-doctype.svg":
            self._send(200, b'<!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg"/>', {"Content-Type": "image/svg+xml"}, head_only=head_only)
        elif p == f"{cdn}spoof-svg-utf16.svg":
            utf16_svg = '<?xml version="1.0" encoding="utf-16"?>\n<!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg"/>'.encode("utf-16")
            self._send(200, utf16_svg, {"Content-Type": "image/svg+xml"}, head_only=head_only)
        elif p == f"{cdn}dup-ct.png":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(VALID_PNG)))
            self.send_header("Connection", "close")
            self.end_headers()
            if not head_only:
                self.wfile.write(VALID_PNG)
        elif p == f"{cdn}redirect-cdn.png":
            self._send(301, b"", {"Location": f"{cdn}ok.png"}, head_only=head_only)
        elif p == f"{cdn}missing.png":
            self._send(404, b"Not Found", {"Content-Type": "text/plain"}, head_only=head_only)
        elif p == "/repo/ok":
            self._send(200, b"<html>ok</html>", {"Content-Type": "text/html"}, head_only=head_only)
        elif p == "/repo/head-405":
            if head_only:
                self._send(405, b"", {"Allow": "GET"}, head_only=True)
            else:
                self._send(200, b"<html>ok via get</html>", {"Content-Type": "text/html"}, head_only=False)
        elif p == "/repo/redirect-301":
            self._send(301, b"", {"Location": "/repo/ok"}, head_only=head_only)
        elif p == "/repo/redirect-302":
            self._send(302, b"", {"Location": "/repo/redirect-301"}, head_only=head_only)
        elif p == "/repo/redirect-308":
            self._send(308, b"", {"Location": "/repo/ok"}, head_only=head_only)
        elif p == "/repo/redirect-loop":
            self._send(302, b"", {"Location": "/repo/redirect-loop"}, head_only=head_only)
        elif p == "/repo/redirect-ssrf-host":
            self._send(302, b"", {"Location": "https://evil.example/secret"}, head_only=head_only)
        elif p == "/repo/redirect-ssrf-metadata":
            self._send(301, b"", {"Location": "http://169.254.169.254/latest/meta-data/"}, head_only=head_only)
        elif p == "/repo/not-found":
            self._send(404, b"missing", {"Content-Type": "text/plain"}, head_only=head_only)
        elif p == "/repo/server-err":
            self._send(500, b"boom", {"Content-Type": "text/plain"}, head_only=head_only)
        elif p == "/repo/slow":
            self.slow_release.wait(timeout=2.0)
            try:
                self._send(200, b"late", {"Content-Type": "text/plain"}, head_only=head_only)
            except OSError:
                return
        else:
            self._send(404, b"unknown", {"Content-Type": "text/plain"}, head_only=head_only)


class LiveCdnHealthMockServerTests(unittest.TestCase):
    server: http.server.ThreadingHTTPServer
    thread: threading.Thread
    port: int
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        _MockCDNHandler.slow_release = threading.Event()
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockCDNHandler)
        cls.port = int(cls.server.server_address[1])
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        _MockCDNHandler.slow_release.set()
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def _probe_local(self, path: str, **kwargs: object) -> mod.ProbeResult:
        return mod.probe_url(
            f"{self.base_url}{path}",
            allowed_hosts=frozenset({"127.0.0.1"}),
            allow_loopback_http=True,
            allowed_ports=frozenset({self.port}),
            **kwargs,  # type: ignore[arg-type]
        )

    def test_cdn_200_valid_png_svg_gif_and_sha256_match(self) -> None:
        png_sha = hashlib.sha256(VALID_PNG).hexdigest()
        res_png = self._probe_local(
            f"{mod.CDN_PATH_PREFIX}ok.png",
            kind="cdn",
            require_cdn_prefix=True,
            expected_sha256=png_sha,
        )
        self.assertTrue(res_png.ok, res_png)
        self.assertEqual(res_png.status, 200)
        self.assertEqual(res_png.content_type, "image/png")
        self.assertEqual(res_png.payload_bytes, len(VALID_PNG))
        self.assertEqual(res_png.sha256, png_sha)

        res_svg = self._probe_local(f"{mod.CDN_PATH_PREFIX}ok.svg", kind="cdn", require_cdn_prefix=True)
        self.assertTrue(res_svg.ok, res_svg)
        self.assertEqual(res_svg.content_type, "image/svg+xml")

        res_gif = self._probe_local(f"{mod.CDN_PATH_PREFIX}ok.gif", kind="cdn", require_cdn_prefix=True)
        self.assertTrue(res_gif.ok, res_gif)
        self.assertEqual(res_gif.content_type, "image/gif")

        # SHA-256 mismatch must fail closed.
        res_bad_sha = self._probe_local(
            f"{mod.CDN_PATH_PREFIX}ok.png",
            kind="cdn",
            require_cdn_prefix=True,
            expected_sha256="0" * 64,
        )
        self.assertFalse(res_bad_sha.ok)
        self.assertIn("SHA-256 mismatch", res_bad_sha.error or "")

    def test_cdn_rejects_zero_byte_wrong_mime_spoofed_magic_redirect_and_404(self) -> None:
        cases = (
            ("empty.png", "empty 0-byte"),
            ("wrong-mime.png", "unexpected Content-Type"),
            ("spoof-magic.png", "missing PNG signature"),
            ("redirect-cdn.png", "HTTP 301 redirect"),
            ("missing.png", "unexpected HTTP status 404"),
        )
        for fname, expected_err in cases:
            with self.subTest(fname=fname):
                res = self._probe_local(f"{mod.CDN_PATH_PREFIX}{fname}", kind="cdn", require_cdn_prefix=True)
                self.assertFalse(res.ok, res)
                self.assertIn(expected_err, res.error or "")

    def test_link_200_301_302_head_405_fallback_404_500_loop_and_timeout(self) -> None:
        for path in ("/repo/ok", "/repo/head-405", "/repo/redirect-301", "/repo/redirect-302"):
            with self.subTest(ok_path=path):
                res = self._probe_local(path, kind="link")
                self.assertTrue(res.ok, res)
                self.assertEqual(res.status, 200)

        res_404 = self._probe_local("/repo/not-found", kind="link")
        self.assertFalse(res_404.ok)
        self.assertEqual(res_404.status, 404)

        res_500 = self._probe_local("/repo/server-err", kind="link")
        self.assertFalse(res_500.ok)
        self.assertEqual(res_500.status, 500)

        res_loop = self._probe_local("/repo/redirect-loop", kind="link")
        self.assertFalse(res_loop.ok)
        self.assertIn("redirect loop", res_loop.error or "")

        res_slow = self._probe_local("/repo/slow", kind="link", timeout=0.15)
        self.assertFalse(res_slow.ok)
        self.assertIn("request failed", res_slow.error or "")

    def test_redirect_ssrf_to_unallowlisted_host_or_metadata_blocked(self) -> None:
        for path in ("/repo/redirect-ssrf-host", "/repo/redirect-ssrf-metadata"):
            with self.subTest(ssrf_redirect=path):
                res = self._probe_local(path, kind="link")
                self.assertFalse(res.ok, res)
                self.assertIn("SSRF_BLOCKED:", res.error or "")

    def test_live_mode_ssrf_policy_blocks_all_bypass_classes(self) -> None:
        blocked_urls = (
            "http://github.com/AutomatestHQ/shaft",
            "file:///etc/passwd",
            "ftp://github.com/AutomatestHQ/shaft",
            "https://github.com@evil.example/AutomatestHQ/shaft",
            "https://evil.example/AutomatestHQ/shaft",
            "https://github.com:8443/AutomatestHQ/shaft",
            "https://127.0.0.1/admin",
            "https://[::1]/admin",
            "https://169.254.169.254/latest/meta-data/",
            "https://github.com/AutomatestHQ/shaft\r\nX-Injected: 1",
        )
        for bad in blocked_urls:
            with self.subTest(bad_url=bad):
                res = mod.probe_url(bad, kind="link", allowed_hosts=mod.REPO_DOCS_ALLOWED_HOSTS)
                self.assertFalse(res.ok, res)
                self.assertIn("SSRF_BLOCKED:", res.error or "")

        for bad_cdn in (
            "https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/../README.md",
            "https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/%2e%2e/README.md",
            "https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/./ok.png",
            "https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/ok.png/",
            "https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/noext",
            "https://raw.githubusercontent.com/AutomatestHQ/other/main/secret.png",
        ):
            with self.subTest(bad_cdn=bad_cdn):
                res = mod.probe_url(
                    bad_cdn,
                    kind="cdn",
                    allowed_hosts=mod.CDN_ALLOWED_HOSTS,
                    require_cdn_prefix=True,
                )
                self.assertFalse(res.ok, res)
                self.assertIn("SSRF_BLOCKED:", res.error or "")

    def test_dns_rebinding_to_private_reserved_or_ipv4_mapped_ip_blocked(self) -> None:
        forbidden_ips = (
            (socket.AF_INET, "127.0.0.1"),
            (socket.AF_INET, "10.0.0.1"),
            (socket.AF_INET, "172.16.0.1"),
            (socket.AF_INET, "192.168.1.1"),
            (socket.AF_INET, "169.254.169.254"),
            (socket.AF_INET, "0.0.0.0"),
            (socket.AF_INET6, "::1"),
            (socket.AF_INET6, "fe80::1"),
            (socket.AF_INET6, "::ffff:127.0.0.1"),
            (socket.AF_INET6, "::ffff:169.254.169.254"),
            (socket.AF_INET6, "64:ff9b::127.0.0.1"),
            (socket.AF_INET6, "64:ff9b::169.254.169.254"),
            (socket.AF_INET6, "64:ff9b:1::10.0.0.1"),
            (socket.AF_INET6, "2002:7f00:0001::1"),
        )
        for family, ip in forbidden_ips:
            with self.subTest(ip=ip):
                fake_resolver = lambda host, port, type=0, _f=family, _ip=ip: [  # noqa: E731
                    (_f, socket.SOCK_STREAM, 6, "", (_ip, port))
                ]
                res = mod.probe_url(
                    "https://github.com/AutomatestHQ/shaft",
                    kind="link",
                    allowed_hosts=mod.REPO_DOCS_ALLOWED_HOSTS,
                    resolver=fake_resolver,
                )
                self.assertFalse(res.ok, res)
                self.assertIn("SSRF_BLOCKED:", res.error or "")

    def test_real_repo_target_extraction_includes_pinned_cdn_chaos_vr_and_zero_policy_errors(self) -> None:
        cdn_targets, link_targets, errors = mod.extract_profile_targets(REPO_ROOT)
        self.assertEqual(errors, [])
        cdn_urls = {u for u, _ in cdn_targets}
        for pinned in mod.PINNED_CDN_ASSETS:
            self.assertIn(f"{mod.CDN_BASE_PREFIX}{pinned}", cdn_urls)
        self.assertIn(f"{mod.CDN_BASE_PREFIX}chaos-vr-lockup-dark.svg", cdn_urls)
        self.assertIn(f"{mod.CDN_BASE_PREFIX}automatest-lockup-light.svg", cdn_urls)
        self.assertIn("https://github.com/AutomatestHQ/chaos-vr", link_targets)
        self.assertIn("https://github.com/AutomatestHQ/automatest-shop-demo", link_targets)
        self.assertIn("https://github.com/AutomatestHQ/shaft", link_targets)
        self.assertIn("https://docs.automatest.org/", link_targets)
        self.assertIn("https://www.automatest.org/", link_targets)

    def test_r1_hardening_svg_spoofs_308_timeout_validation_and_parent_symlink(self) -> None:
        # Spoofed SVG HTML/comment and DOCTYPE/ENTITY payloads rejected.
        res_comment = self._probe_local(f"{mod.CDN_PATH_PREFIX}spoof-svg-comment.svg", kind="cdn", require_cdn_prefix=True)
        self.assertFalse(res_comment.ok)
        self.assertIn("not <svg>", res_comment.error or "")

        res_dtd = self._probe_local(f"{mod.CDN_PATH_PREFIX}spoof-svg-doctype.svg", kind="cdn", require_cdn_prefix=True)
        self.assertFalse(res_dtd.ok)
        self.assertIn("DOCTYPE/ENTITY", res_dtd.error or "")

        # 308 redirect followed safely within allowlist.
        res_308 = self._probe_local("/repo/redirect-308", kind="link")
        self.assertTrue(res_308.ok, res_308)

        # Invalid timeouts rejected cleanly without crashing.
        for bad_t in (0, -1.0, float("nan"), float("inf"), 999.0):
            res_t = self._probe_local("/repo/ok", kind="link", timeout=bad_t)
            self.assertFalse(res_t.ok)
            self.assertIn("invalid timeout", res_t.error or "")

        # Parent symlink on profile/ rejected in extract_profile_targets.
        import tempfile
        with tempfile.TemporaryDirectory(prefix="cdn-sym-") as td:
            root = Path(td) / "repo"
            root.mkdir()
            (root / "profile").symlink_to(REPO_ROOT / "profile")
            _, _, errs = mod.extract_profile_targets(root)
            self.assertTrue(any("symlink" in e for e in errs), errs)

    def test_r2_hardening_utf16_svg_dtd_dup_headers_malformed_ipv6_and_non_dict_json(self) -> None:
        # 1. UTF-16 encoded SVG with DOCTYPE/ENTITY blocked via expat.
        res_u16 = self._probe_local(f"{mod.CDN_PATH_PREFIX}spoof-svg-utf16.svg", kind="cdn", require_cdn_prefix=True)
        self.assertFalse(res_u16.ok)
        self.assertIn("DOCTYPE/ENTITY", res_u16.error or "")

        # 2. Conflicting duplicate Content-Type headers rejected.
        res_dup = self._probe_local(f"{mod.CDN_PATH_PREFIX}dup-ct.png", kind="cdn", require_cdn_prefix=True)
        self.assertFalse(res_dup.ok)
        self.assertIn("conflicting duplicate 'content-type'", res_dup.error or "")

        # 3. Malformed IPv6 bracket URL fails cleanly with SSRF_BLOCKED (no uncaught ValueError).
        res_ipv6 = mod.probe_url("https://[invalid/path", kind="link", allowed_hosts=mod.REPO_DOCS_ALLOWED_HOSTS)
        self.assertFalse(res_ipv6.ok)
        self.assertIn("SSRF_BLOCKED:", res_ipv6.error or "")

        # 4. Non-dict JSON manifest/catalog and query/fragment in catalog asset path rejected cleanly.
        import tempfile
        with tempfile.TemporaryDirectory(prefix="cdn-nondict-") as td:
            root = Path(td) / "repo"
            (root / "profile" / "assets").mkdir(parents=True)
            (root / "profile" / "assets" / "asset-manifest.json").write_text("[]", encoding="utf-8")
            (root / "profile" / "README.md").write_text("See https://[bad-ipv6\n", encoding="utf-8")
            (root / "profile" / "catalog.json").write_text(
                '{"products": [{"lockupLight": "ok.svg?v=1"}]}', encoding="utf-8"
            )
            _, _, errs = mod.extract_profile_targets(root)
            self.assertTrue(any("root must be a JSON object" in e for e in errs), errs)
            self.assertTrue(any("malformed URL" in e for e in errs), errs)
            self.assertTrue(any("query/fragment forbidden" in e for e in errs), errs)


if __name__ == "__main__":
    unittest.main()
