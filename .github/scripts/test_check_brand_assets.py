"""Unit tests for check_brand_assets.py (#16 hardening)."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import check_brand_assets as cba  # noqa: E402


def _copy_repo(dst: Path) -> Path:
    target = dst / "repo"
    shutil.copytree(REPO_ROOT / "profile", target / "profile")
    shutil.copy2(REPO_ROOT / "README.md", target / "README.md")
    return target


def _load_manifest(root: Path) -> tuple[Path, dict[str, object]]:
    mpath = root / "profile" / "assets" / "fonts" / "caliber-duo-font-manifest.json"
    return mpath, json.loads(mpath.read_text(encoding="utf-8"))


def _sync_asset_manifest(root: Path) -> None:
    payload = cba.build_asset_manifest(root)
    (root / "profile" / "assets" / cba.ASSET_MANIFEST_FILE).write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )


def _make_rgb_png(width: int, height: int, rgb: tuple[int, int, int]) -> bytes:
    def chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    row = b"\x00" + bytes(rgb) * width
    idat = zlib.compress(row * height)
    return cba.PNG_SIG + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def _parse_workflow_steps(yaml_text: str) -> list[dict[str, str]]:
    """Minimal stdlib parser extracting top-level key/value pairs for each job step block."""
    steps: list[dict[str, str]] = []
    in_steps = False
    steps_indent = -1
    step_item_indent: int | None = None
    cur: dict[str, str] | None = None
    for raw_line in yaml_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if not in_steps:
            if stripped == "steps:":
                in_steps = True
                steps_indent = indent
            continue
        if indent <= steps_indent:
            break
        if stripped.startswith("- ") and (step_item_indent is None or indent == step_item_indent):
            step_item_indent = indent
            cur = {}
            steps.append(cur)
            rest = stripped[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                cur[k.strip()] = v.strip()
        elif cur is not None and step_item_indent is not None and indent == step_item_indent + 2 and ":" in stripped:
            k, v = stripped.split(":", 1)
            cur[k.strip()] = v.strip()
    return steps


class CheckBrandAssetsTests(unittest.TestCase):
    def test_real_repo_passes(self) -> None:
        self.assertEqual(cba.check_repo(REPO_ROOT), [])

    def test_manifest_rejects_extra_non_canonical_font_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            mpath, manifest = _load_manifest(root)
            manifest["fonts"].append({
                "family": "Evil Sans",
                "style": "Regular",
                "weight": 400,
                "woff2": {"file": "EvilSans-Regular.woff2", "bytes": 12, "sha256": "0" * 64},
                "ttf": {"file": "EvilSans-Regular.ttf", "bytes": 12, "sha256": "0" * 64},
            })
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("non-canonical font entry 'EvilSans-Regular.woff2'" in e for e in errs), errs)

    def test_manifest_rejects_non_dict_or_missing_woff2_ttf_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            mpath, manifest = _load_manifest(root)
            manifest["fonts"].append("bad-entry")
            manifest["fonts"].append({"family": "X"})
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("fonts[4] must be an object" in e for e in errs), errs)
            self.assertTrue(any("fonts[5] missing valid woff2.file" in e for e in errs), errs)

    def test_manifest_rejects_mismatched_pair_and_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            mpath, manifest = _load_manifest(root)
            manifest["fonts"][0]["ttf"]["file"] = "CaliberDisplay-SemiBold.ttf"
            manifest["fonts"][1]["weight"] = True
            manifest["fonts"][2]["weight"] = 500.0
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("pairs with non-canonical ttf" in e for e in errs), errs)
            self.assertEqual(sum("metadata" in e for e in errs), 2, errs)

    def test_manifest_validates_schema_version_suite_id(self) -> None:
        for key, bad_val in (
            ("schema", "caliber-font-manifest/v2"),
            ("version", "2.0.0"),
            ("fontSuiteId", "other-v1"),
        ):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo(Path(tmp))
                mpath, manifest = _load_manifest(root)
                manifest[key] = bad_val
                mpath.write_text(json.dumps(manifest), encoding="utf-8")
                errs = cba.check_repo(root)
                self.assertTrue(any(f"{key} {bad_val!r}" in e for e in errs), errs)

    def test_manifest_rejects_non_object_and_non_list_fonts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            mpath = root / "profile" / "assets" / "fonts" / "caliber-duo-font-manifest.json"
            mpath.write_text("[]", encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("root must be a JSON object" in e for e in errs), errs)
            mpath.write_text(json.dumps({
                "schema": cba.EXPECTED_MANIFEST_SCHEMA,
                "version": cba.EXPECTED_MANIFEST_VERSION,
                "fontSuiteId": cba.EXPECTED_FONT_SUITE_ID,
                "fonts": {},
            }), encoding="utf-8")
            errs2 = cba.check_repo(root)
            self.assertTrue(any("fonts must be a JSON array" in e for e in errs2), errs2)

    def test_css_quote_aware_comment_stripping(self) -> None:
        stripped, errs = cba._strip_css_comments('.a { content: "/*"; } @import "x.css"; /* keep out */')
        self.assertEqual(errs, [])
        self.assertIn('@import "x.css";', stripped)
        self.assertNotIn("keep out", stripped)
        self.assertIn('"/*"', stripped)

        _, unclosed_comment = cba._strip_css_comments("/* oops")
        self.assertTrue(any("unterminated CSS comment" in e for e in unclosed_comment))

        _, unclosed_str = cba._strip_css_comments('.a { content: "abc\n"; }')
        self.assertTrue(any("unterminated CSS string" in e for e in unclosed_str))

        _, unclosed_url = cba._strip_css_comments(".a { background: url(foo.png")
        self.assertTrue(any("unterminated CSS url" in e for e in unclosed_url))

        url_with_slash_star, u_errs = cba._strip_css_comments(".a { background: url(x/*); fill: #06080D; background: url(*/); }")
        self.assertEqual(u_errs, [])
        self.assertIn("fill: #06080D;", url_with_slash_star)

        self.assertFalse(cba._is_unquoted_url_open("éurl(x)", 4))

    def test_css_font_face_src_local_and_non_src_url_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            css_path = root / "profile" / "assets" / "fonts" / "caliber-duo.css"
            base = css_path.read_text(encoding="utf-8")
            css_path.write_text(
                base.replace(
                    "src: url('./CaliberDisplay-Bold.woff2') format('woff2');",
                    "src: local('Comic Sans MS'), url('./CaliberDisplay-Bold.woff2') format('truetype');",
                    1,
                ),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("@font-face src must be" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            css_path = root / "profile" / "assets" / "fonts" / "caliber-duo.css"
            base = css_path.read_text(encoding="utf-8")
            css_path.write_text(
                base.replace(
                    "src: url('./CaliberDisplay-Bold.woff2') format('woff2');",
                    "font-display: url('./CaliberDisplay-Bold.woff2'); src: local('Arial');",
                    1,
                ),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("@font-face src must be" in e for e in errs), errs)

    def test_css_font_face_brace_in_string_and_descriptor_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            css_path = root / "profile" / "assets" / "fonts" / "caliber-duo.css"
            css_text = css_path.read_text(encoding="utf-8")
            css_path.write_text(
                css_text + "\n@font-face { font-family: 'X}'; src: url('./Ghost.woff2') format('woff2'); font-weight: 400; font-style: normal; }\n",
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("Ghost.woff2" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            css_path = root / "profile" / "assets" / "fonts" / "caliber-duo.css"
            css_text = css_path.read_text(encoding="utf-8")
            css_path.write_text(css_text.replace("font-weight: 700;", "font-weight: 900;", 1), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("descriptor mismatch" in e for e in errs), errs)

    def test_css_mono_delimiter_stack_rejects_bypasses(self) -> None:
        valid_cases = [
            ":root { --caliber-font-mono: 'JetBrains Mono', monospace; }",
            ':root { --caliber-font-mono: "JetBrains Mono"; }',
            "@media all { :root { --caliber-font-mono: 'IBM Plex Mono'; } } :root { --caliber-font-mono: 'JetBrains Mono' !important; }",
            ":root { --caliber-font-mono: 'JetBrains Mono' !important; --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono' /* ' */ !important; }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; background: url(a/* ' */b); }",
        ]
        for css in valid_cases:
            with self.subTest(valid=css):
                stripped, s_errs = cba._strip_css_comments(css)
                self.assertEqual(s_errs, [])
                _, _, errs = cba._scan_caliber_css(stripped)
                self.assertEqual(errs, [], f"{css} -> {errs}")

        invalid_cases = [
            '.root { --caliber-font-mono: "JetBrains Mono"; }',
            ".spoof { content: \"; --caliber-font-mono: 'JetBrains Mono'\"; }",
            ".spoof { content: \"}\"; --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; --caliber-font-mono: 'IBM Plex Mono'",
            ":root { --caliber-font-mono: 'IBM Plex Mono'; } .dead { --caliber-font-mono: 'JetBrains Mono'; }",
            ":root { --caliber-font-mono: 'IBM Plex Mono'; } html { --caliber-font-mono: 'JetBrains Mono'; }",
            "@keyframes x { from { --caliber-font-mono: 'JetBrains Mono'; } }",
            "@media (max-width: 0px) { :root { --caliber-font-mono: 'JetBrains Mono'; } }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; } @media (min-width: 0px) { :root { --caliber-font-mono: 'IBM Plex Mono'; } }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; x: (; --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; ) }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; /* ' */ --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono', ; }",
            ":root { --caliber-font-mono: 'JetBrains Mono', ''; }",
            ":root { --caliber-font-mono: 'JetBrains Mono', 'mono; }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; } :root[data-theme='dark'] { --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; } html:root { --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; } :is(:root) { --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; & { --caliber-font-mono: 'IBM Plex Mono'; } }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; } @container (min-width: 0px) { :root { --caliber-font-mono: 'IBM Plex Mono'; } }",
            ":root { --caliber-font-mono: 'JetBrains Mono' !important; } body { --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono' !important; } * { --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono' !important; } :root[data-theme='dark'] { --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono' !important; } @media all { body { --caliber-font-mono: 'IBM Plex Mono'; } }",
            ":root { --caliber-font-mono: 'JetBrains Mono' !important; } :root, body { --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono' !important; & { --caliber-font-mono: 'IBM Plex Mono'; } }",
            ":root { --caliber-font-mono: 'JetBrains Mono' !important; } @media all { :root { --caliber-font-mono: 'IBM Plex Mono' !important; } }",
            ":root { --caliber-font-mono: 'JetBrains Mono'; background: url(a/* ' */b); --caliber-font-mono: 'IBM Plex Mono'; }",
            ":root { --caliber-font-mono: 'JetBrains Mono\"; }",
            ":root { --caliber-font-mono: 'JetBrains Mono !important'; }",
            "--caliber-font-mono: 'JetBrains Mono';",
        ]
        for css in invalid_cases:
            with self.subTest(invalid=css):
                stripped, s_errs = cba._strip_css_comments(css)
                _, _, scan_errs = cba._scan_caliber_css(stripped)
                self.assertTrue(bool(s_errs or scan_errs), f"expected failure for: {css}")

    def test_css_rejects_bad_uri_legacy_hex_and_automa_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            css_path = root / "profile" / "assets" / "fonts" / "caliber-duo.css"
            base = css_path.read_text(encoding="utf-8")
            css_path.write_text(base + "\n.x { color: #06080D; background: rgb(6, 8, 13); border-color: file:///etc/passwd; content: 'automa-test'; }\n", encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("forbidden @import" in e for e in errs), errs)
            self.assertTrue(any("AUTOMA-TEST" in e for e in errs), errs)
            self.assertTrue(any("#06080D" in e for e in errs), errs)
            self.assertTrue(any("banned legacy hex #06080D" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            css_path = root / "profile" / "assets" / "fonts" / "caliber-duo.css"
            base = css_path.read_text(encoding="utf-8")
            css_path.write_text(base + "\n.x { background: rgb(6, 8, 13); }\n", encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("contains banned legacy hex #06080D" in e for e in errs), errs)

    def test_css_rejects_nested_font_face(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            css_path = root / "profile" / "assets" / "fonts" / "caliber-duo.css"
            base = css_path.read_text(encoding="utf-8")
            css_path.write_text(
                base + "\n@media all { @font-face { font-family: 'Evil'; src: url('./Evil.woff2'); font-weight: 400; font-style: normal; } }\n",
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("@font-face must be top-level" in e for e in errs), errs)

    def test_readme_non_utf8_and_case_insensitive_automa_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            (root / "profile" / "README.md").write_bytes(b"\xff\xfeinvalid")
            errs = cba.check_repo(root)
            self.assertTrue(any("profile/README.md: invalid UTF-8" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            p = root / "README.md"
            p.write_text(p.read_text(encoding="utf-8") + "\nautoma-test\n", encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("README.md: forbidden legacy AUTOMA-TEST" in e for e in errs), errs)

    def test_readme_asset_refs_and_shields_color_ab_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            p = root / "profile" / "README.md"
            p.write_text(
                p.read_text(encoding="utf-8")
                + "\n![x](/profile/assets/missing.png)\n"
                + "see `profile/assets/backticked-missing.png`\n"
                + "![t](profile/assets/../README.md)\n"
                + "![t2](profile/assets/fonts/CaliberDisplay-Bold.woff2/../../README.md)\n"
                + "![h](http://raw.githubusercontent.com/AutomatestHQ/.github/dev/profile/assets/missing.png)\n"
                + "![pr](//raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/hero-light.png)\n"
                + "![pr2](//raw.githubusercontent.com/AutomatestHQ/.github/dev/profile/assets/pr-missing.png)\n"
                + "![ftp](ftp://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/hero-dark.png)\n"
                + "![nh](nothttps://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/hero-light.png)\n"
                + "![xh](x-https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/hero-light.png)\n"
                + "![js](javascript://%0ahttps://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/hero-light.png)\n"
                + "![e](https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/fonts/CaliberDisplay-Bold.woff2/extra.png)\n"
                + "![y](HTTPS://RAW.GITHUBUSERCONTENT.COM/automatesthq/.github/MAIN/profile/assets/hero-light.png)\n"
                + "![z](https://img.shields.io/badge/a-b.json?colorB=06080D)\n"
                + "![z2](//img.shields.io/badge/a-b-06080D.json?colorA=06080D#frag)\n"
                + "![z3](https://img.shields.io/badge/a-b?color=06080D#frag)\n",
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("broken local asset reference missing.png" in e for e in errs), errs)
            self.assertTrue(any("broken local asset reference backticked-missing.png" in e for e in errs), errs)
            self.assertTrue(any("broken local asset reference ../README.md" in e for e in errs), errs)
            self.assertTrue(any("broken local asset reference fonts/CaliberDisplay-Bold.woff2/../../README.md" in e for e in errs), errs)
            self.assertTrue(any("must use https:// for missing.png" in e for e in errs), errs)
            self.assertGreaterEqual(sum("must use https:// for hero-light.png" in e for e in errs), 4, errs)
            self.assertTrue(any("must use https:// for pr-missing.png" in e for e in errs), errs)
            self.assertTrue(any("must use https:// for hero-dark.png" in e for e in errs), errs)
            self.assertTrue(any("broken asset reference pr-missing.png" in e for e in errs), errs)
            self.assertTrue(any("non-main ref 'dev' for missing.png" in e for e in errs), errs)
            self.assertTrue(any("non-main ref 'dev' for pr-missing.png" in e for e in errs), errs)
            self.assertTrue(any("broken asset reference fonts/CaliberDisplay-Bold.woff2/extra.png" in e for e in errs), errs)
            self.assertTrue(any("non-main ref 'MAIN'" in e for e in errs), errs)
            self.assertGreaterEqual(sum("disallowed hex #06080D" in e for e in errs), 3, errs)

    def test_symlink_escapes_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            outside = td / "outside.png"
            outside.write_bytes((REPO_ROOT / "profile" / "assets" / "hero-light.png").read_bytes())
            root = _copy_repo(td)
            hl = root / "profile" / "assets" / "hero-light.png"
            hl.unlink()
            hl.symlink_to(outside)
            errs = cba.check_repo(root)
            self.assertTrue(any("hero-light.png" in e and "symlink" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            outside_doc = td / "README.md"
            outside_doc.write_text("# hi\n", encoding="utf-8")
            root = _copy_repo(td)
            rd = root / "README.md"
            rd.unlink()
            rd.symlink_to(outside_doc)
            errs = cba.check_repo(root)
            self.assertTrue(any("README.md: missing or symlink" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            root = _copy_repo(td)
            real_profile = root / "real_profile"
            (root / "profile").rename(real_profile)
            (root / "profile").symlink_to(real_profile)
            errs = cba.check_repo(root)
            self.assertTrue(any("profile: missing, symlink, or escapes repo root" in e for e in errs), errs)

    def test_case_insensitive_svg_extension_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            bad = root / "profile" / "assets" / "extra-lockup-light.SVG"
            bad.write_text("<svg xmlns='http://www.w3.org/2000/svg' width='10' height='10'/>", encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("extra-lockup-light.SVG" in e for e in errs), errs)

    def test_css_comment_smuggling_and_escape_inside_svg_style_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            injected = text.replace("</svg>", '<style>.a { content: "/*"; fill: #06080D; /* */ }</style></svg>')
            svg.write_text(injected, encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("#06080D" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            injected = text.replace("</svg>", "<style>.a { background: url(x/*); fill: #06080D; background: url(*/); }</style></svg>")
            svg.write_text(injected, encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("#06080D" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            injected = text.replace("</svg>", r"<style>.a { fill: #\30 6080D; }</style></svg>")
            svg.write_text(injected, encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("forbidden CSS escape" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            injected = text.replace("</svg>", r'<rect width="10" height="10" style="fill: #\30 6080D"/></svg>')
            svg.write_text(injected, encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("style: forbidden CSS escape" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            injected = text.replace("</svg>", '<rect width="10" height="10" style="fill: /* x */ #06080D; /* unclosed"/></svg>')
            svg.write_text(injected, encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("style: unterminated CSS comment" in e for e in errs), errs)
            self.assertTrue(any("#06080D" in e for e in errs), errs)

    def test_inline_style_comment_quote_and_duplicate_decl_bypasses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(
                text.replace("</svg>", '<rect width="10" height="10" style="fill: #06080D !important; fill: #FFFFFF"/></svg>'),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("#06080D" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "lockup-dark.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(
                text.replace(
                    "</svg>",
                    '<rect x="0" y="0" width="600" height="600" style="fill: /* a */ #FFFFFF; display: /* b */ none"/>'
                    '<rect x="0" y="0" width="550" height="200" fill="#00335C"/></svg>',
                ),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("#00335C background slab" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "lockup-dark.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(
                text.replace(
                    "</svg>",
                    '<rect x="0" y="0" width="1000" height="400" style="fill: #00335C; content: \'a; fill: none; b\'"/>'
                    '<rect x="0" y="0" width="600" height="600" style="fill: #00335C !important; fill: #FFFFFF"/></svg>',
                ),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertEqual(sum("#00335C background slab" in e for e in errs), 2, errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "lockup-dark.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(
                text.replace("</svg>", '<rect x="0" y="0" width="10" height="10" style="fill: #FFFFFF; stroke-width: /* ok */ 2"/></svg>'),
                encoding="utf-8",
            )
            _sync_asset_manifest(root)
            self.assertEqual(cba.check_repo(root), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "automatest-lockup-light.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(
                text.replace('fill="#FFFFFF"', 'style="fill: #FFFFFF; visibility: /* x */ hidden"', 1),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("missing or hidden squircle tile" in e for e in errs), errs)

    def test_resolve_style_empty_bare_important_and_linear_regex(self) -> None:
        self.assertFalse(cba._IMPORTANT_RE.pattern.startswith(r"\s*"))
        t0 = time.monotonic()
        self.assertIsNone(cba._IMPORTANT_RE.search(" " * 50000))
        self.assertLess(time.monotonic() - t0, 0.5)

        self.assertEqual(cba._resolve_style([("fill", "#00335C"), ("fill", "")]), {"fill": "#00335C"})
        self.assertEqual(cba._resolve_style([("fill", "#00335C"), ("fill", "   ")]), {"fill": "#00335C"})
        self.assertEqual(cba._resolve_style([("fill", "#00335C"), ("fill", "!important")]), {"fill": "#00335C"})
        self.assertEqual(cba._resolve_style([("fill", "#00335C"), ("fill", "  !  IMPORTANT  ")]), {"fill": "#00335C"})
        self.assertEqual(cba._resolve_style([("fill", "!important"), ("fill", "#00335C")]), {"fill": "#00335C"})
        self.assertEqual(cba._resolve_style([("fill", "#00335C !important"), ("fill", "!important")]), {"fill": "#00335C"})
        self.assertEqual(cba._resolve_style([("fill", "#00335C"), ("fill", "!important !important")]), {"fill": "#00335C"})
        self.assertEqual(cba._resolve_style([("fill", "#00335C"), ("fill", "#FFFFFF !important !important")]), {"fill": "#00335C"})
        self.assertEqual(cba._resolve_style([("fill", "#00335C"), ("fill", "#FFFFFF !important x")]), {"fill": "#00335C"})
        self.assertEqual(cba._resolve_style([("fill", "#00335C"), ("fill", "!foo")]), {"fill": "#00335C"})
        self.assertEqual(cba._resolve_style([("content", '"hi!"')]), {"content": '"hi!"'})
        self.assertEqual(cba._resolve_style([("fill", "#00335C !important"), ("fill", "#FFFFFF !important")]), {"fill": "#FFFFFF"})

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "lockup-dark.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(
                text.replace(
                    "</svg>",
                    '<rect x="0" y="0" width="1000" height="400" style="fill: #00335C; fill: ; fill: !important"/>'
                    '<rect x="0" y="0" width="1000" height="400" style="fill: !important; fill: #00335C"/>'
                    "</svg>",
                ),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertEqual(sum("#00335C background slab" in e for e in errs), 2, errs)

    def test_asset_url_lookbehind_and_root_readme(self) -> None:
        base_url = "https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/hero-light.png"
        for smuggled in (
            f"javascript:{base_url}",
            f"data:text/html,{base_url}",
            f"http://evil.com/{base_url}",
            f"javascript:&#10;{base_url}",
            f"http://evil.com?{base_url}",
            f"http://evil.com@{base_url}",
        ):
            with self.subTest(smuggled=smuggled):
                m = cba._ASSET_URL_RE.search(smuggled)
                self.assertIsNotNone(m)
                self.assertIsNone(m.group(1))

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            rd = root / "README.md"
            rd.write_text(
                rd.read_text(encoding="utf-8")
                + f"\nSee banner:\n{base_url}\n"
                + f"https://www.automatest.org/\n{base_url}\n"
                + f"http://example.com\n{base_url}\n",
                encoding="utf-8",
            )
            self.assertEqual(cba.check_repo(root), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            rd = root / "README.md"
            rd.write_text(
                rd.read_text(encoding="utf-8")
                + f"\n![js1](javascript:{base_url})\n"
                + f"![d1](data:text/html,{base_url})\n"
                + f"![p1](http://evil.com/{base_url})\n"
                + f'<a href="javascript:\n{base_url}">x</a>\n'
                + f'<a href="javascript://\n{base_url}">x</a>\n'
                + f'<a href="javascript:\n {base_url}">x</a>\n'
                + f'<a href="javascript: {base_url}">x</a>\n'
                + f'<a href="data:text/html, {base_url}">x</a>\n'
                + f'<a href="data:text/html,\n{base_url}">x</a>\n'
                + "![loc](profile/assets/root-missing.png)\n"
                + "![badge](https://img.shields.io/badge/a-b?color=06080D)\n"
                + "legacy #526378\n",
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertEqual(sum("README.md: raw asset URL must use https:// for hero-light.png" in e for e in errs), 9, errs)
            self.assertTrue(any("README.md: broken local asset reference root-missing.png" in e for e in errs), errs)
            self.assertTrue(any("README.md: shields badge uses disallowed hex #06080D" in e for e in errs), errs)
            self.assertTrue(any("README.md: parent Automatest doc must not contain #526378" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            (root / "README.md").write_bytes(b"\xff\xfeinvalid")
            errs = cba.check_repo(root)
            self.assertTrue(any("README.md: invalid UTF-8" in e for e in errs), errs)

    def test_rect_bbox_direct(self) -> None:
        node = ET.fromstring(
            '<rect x="1" y="2" width="10" height="20" '
            'style="x: /* c */ 10px !important; x: 99; y: 20px; width: 100%; height: 50px; height: ; height: !important"/>'
        )
        mat = cba._parse_transform("translate(5, 10) scale(2, 1)")
        self.assertEqual(cba._rect_bbox(node, mat, 200.0, 100.0), (25.0, 30.0, 425.0, 80.0))

        bad = ET.fromstring('<rect x="0" y="0" style="width: NaN; height: 10"/>')
        with self.assertRaises(ValueError):
            cba._rect_bbox(bad, cba.IDENTITY, 200.0, 100.0)

    def test_check_lockup_geometry_direct_and_stroke_width_important(self) -> None:
        good = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2400 1024">'
            '<rect x="100" y="100" width="600" height="600" fill="#FFFFFF" '
            'style="stroke-width: 4 !important; stroke-width: 800; stroke-width: !important"/>'
            '<g id="wordmark"><path d="M 800 200 L 1800 200 L 1800 600 L 800 600 Z" '
            'style="stroke-width: 4 !important; stroke-width: 800"/></g>'
            "</svg>"
        )
        self.assertEqual(cba._check_lockup_geometry("good.svg", good, 2400.0, 1024.0), [])

        overlap_tile = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2400 1024">'
            '<rect x="100" y="100" width="600" height="600" fill="#FFFFFF" '
            'style="stroke-width: 400 !important; stroke-width: 0"/>'
            '<g id="wordmark"><path d="M 800 200 L 1800 200 L 1800 600 L 800 600 Z"/></g>'
            "</svg>"
        )
        errs_tile = cba._check_lockup_geometry("tile.svg", overlap_tile, 2400.0, 1024.0)
        self.assertTrue(any("lockup overlap gap=" in e for e in errs_tile), errs_tile)

        overlap_wm = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2400 1024">'
            '<rect x="100" y="100" width="600" height="600" fill="#FFFFFF"/>'
            '<g id="wordmark"><path d="M 800 200 L 2350 200 L 2350 600 L 800 600 Z" '
            'style="stroke-width: 300 !important; stroke-width: 0"/></g>'
            "</svg>"
        )
        errs_wm = cba._check_lockup_geometry("wm.svg", overlap_wm, 2400.0, 1024.0)
        self.assertTrue(any("lockup overlap gap=" in e for e in errs_wm), errs_wm)
        self.assertTrue(any("wordmark overflows canvas" in e for e in errs_wm), errs_wm)

        bad_meta = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" preserveAspectRatio="none">'
            '<rect x="100" y="100" width="600" height="600" style="fill: #FFFFFF; display: /* x */ none"/>'
            '<text x="2500" style="text-anchor: end !important; text-anchor: start">X</text>'
            "</svg>"
        )
        errs_meta = cba._check_lockup_geometry("meta.svg", bad_meta, 2400.0, 1024.0)
        self.assertTrue(any("lockup viewBox" in e for e in errs_meta), errs_meta)
        self.assertTrue(any("preserveAspectRatio" in e for e in errs_meta), errs_meta)
        self.assertTrue(any("unsupported <text text-anchor='end'>" in e for e in errs_meta), errs_meta)
        self.assertTrue(any("starts outside canvas" in e for e in errs_meta), errs_meta)
        self.assertTrue(any("could not determine lockup emblem/wordmark bounds" in e for e in errs_meta), errs_meta)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "automatest-lockup-light.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(
                text.replace('fill="#FFFFFF"', 'fill="#FFFFFF" style="stroke-width: 200 !important; stroke-width: 0"', 1),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("wide lockup optical gap=" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "automatest-lockup-light.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(
                text.replace('fill="#FFFFFF"', 'fill="#FFFFFF" style="stroke-width: 2 !important; stroke-width: 200"', 1),
                encoding="utf-8",
            )
            _sync_asset_manifest(root)
            self.assertEqual(cba.check_repo(root), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "automatest-lockup-light.svg"
            text = svg.read_text(encoding="utf-8")
            idx = text.rfind("<path ")
            self.assertNotEqual(idx, -1)
            svg.write_text(
                text[:idx] + '<path style="stroke-width: 200 !important; stroke-width: 0" ' + text[idx + len("<path ") :],
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("wide lockup optical gap=" in e or "wordmark overflows canvas" in e for e in errs), errs)

    def test_inline_style_inert_comment_backslash_and_quoted_backslash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(
                text.replace("</svg>", r'<rect width="10" height="10" style="fill: /* \ */ #FFFFFF"/></svg>'),
                encoding="utf-8",
            )
            _sync_asset_manifest(root)
            self.assertEqual(cba.check_repo(root), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(
                text.replace("</svg>", r'''<rect width="10" height="10" style="content: '\\'; fill: #FFFFFF"/></svg>'''),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("style: forbidden CSS escape" in e for e in errs), errs)
            self.assertFalse(any("unterminated CSS string" in e for e in errs), errs)

    def test_wide_lockup_inherited_group_and_root_stroke_width(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "automatest-lockup-light.svg"
            text = svg.read_text(encoding="utf-8")
            # Positive: modest inherited stroke-width on both <g> groups keeps clearance valid.
            updated = text.replace("<g transform=\"translate(24,24)", "<g stroke-width=\"2\" transform=\"translate(24,24)", 1)
            updated = updated.replace("<g transform=\"translate(283.2,170.4)", "<g style=\"stroke-width: 2\" transform=\"translate(283.2,170.4)", 1)
            svg.write_text(updated, encoding="utf-8")
            _sync_asset_manifest(root)
            self.assertEqual(cba.check_repo(root), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "automatest-lockup-light.svg"
            text = svg.read_text(encoding="utf-8")
            # Positive: large <g> stroke-width overridden by child <path style="stroke-width: 0">.
            updated = text.replace("<g transform=\"translate(283.2,170.4)", "<g stroke-width=\"800\" transform=\"translate(283.2,170.4)", 1)
            idx = updated.rfind("<path ")
            updated = updated[:idx] + '<path style="stroke-width: 0" ' + updated[idx + len("<path ") :]
            svg.write_text(updated, encoding="utf-8")
            _sync_asset_manifest(root)
            self.assertEqual(cba.check_repo(root), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "automatest-lockup-light.svg"
            text = svg.read_text(encoding="utf-8")
            # Negative: wordmark <g> inherited stroke-width collapses optical gap / overflows canvas.
            updated = text.replace(
                "<g transform=\"translate(283.2,170.4)",
                "<g style=\"stroke-width: 600 !important; stroke-width: 0\" transform=\"translate(283.2,170.4)",
                1,
            )
            svg.write_text(updated, encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("wide lockup optical gap=" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "automatest-lockup-light.svg"
            text = svg.read_text(encoding="utf-8")
            # Negative: emblem <g> stroke-width inherited when tile <rect> uses stroke-width: inherit.
            updated = text.replace("<g transform=\"translate(24,24)", "<g stroke-width=\"400\" transform=\"translate(24,24)", 1)
            updated = updated.replace('stroke-width="18"', 'stroke-width="18" style="stroke-width: inherit"', 1)
            svg.write_text(updated, encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("wide lockup optical gap=" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "automatest-lockup-light.svg"
            text = svg.read_text(encoding="utf-8")
            # Negative: <svg> root stroke-width inherited by wordmark <path>.
            updated = text.replace("<svg ", '<svg stroke-width="600" ', 1)
            svg.write_text(updated, encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("wide lockup optical gap=" in e for e in errs), errs)

        # Nested <g> inside wide lockup wordmark inherits stroke-width and detects vertical pad_y overflow.
        nested_wide = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" width="962.2" height="240" viewBox="0 0 962.2 240" aria-label="Automatest">'
            '<g transform="translate(24,24) scale(0.1875)">'
            '<rect x="16" y="16" width="992" height="992" fill="#FFFFFF" stroke-width="18"/>'
            "</g>"
            '<g transform="translate(283.2,170.4) scale(0.14,-0.14)">'
            '<path d="M 100 0 L 500 0 L 500 400 L 100 400 Z"/>'
            '<g stroke-width="1200"><path d="M 200 100 L 400 100 L 400 300 L 200 300 Z"/></g>'
            "</g></svg>"
        )
        n_errs = cba._check_wide_lockup_geometry("nested-wide.svg", nested_wide, 962.2, 240.0, "Automatest")
        self.assertTrue(any("wide lockup optical gap=" in e for e in n_errs), n_errs)
        self.assertTrue(any("wordmark overflows canvas" in e for e in n_errs), n_errs)

        # Vertical pad_y overflow with small horizontal extent (optical gap stays valid, y overflows).
        pad_y_wide = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" width="962.2" height="240" viewBox="0 0 962.2 240" aria-label="Automatest">'
            '<g transform="translate(24,24) scale(0.1875)">'
            '<rect x="16" y="16" width="992" height="992" fill="#FFFFFF" stroke-width="18"/>'
            "</g>"
            '<g transform="translate(400,120) scale(0.1,1.0)">'
            '<path stroke-width="300" d="M 0 0 L 100 0 L 100 10 L 0 10 Z"/>'
            "</g></svg>"
        )
        py_errs = cba._check_wide_lockup_geometry("pady-wide.svg", pad_y_wide, 962.2, 240.0, "Automatest")
        self.assertTrue(any("wordmark overflows canvas" in e for e in py_errs), py_errs)
        self.assertFalse(any("wide lockup optical gap=" in e for e in py_errs), py_errs)

    def test_negative_stroke_width_rejected_and_clamped(self) -> None:
        # Lockup geometry: negative stroke-width cannot mask overlap or canvas overflow.
        overlap_masked = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2400 1024">'
            '<rect x="100" y="100" width="600" height="600" fill="#FFFFFF" stroke-width="-400"/>'
            '<g id="wordmark" style="stroke-width: -200">'
            '<path d="M 650 200 L 2450 200 L 2450 600 L 650 600 Z" stroke-width="-500"/>'
            "</g></svg>"
        )
        errs = cba._check_lockup_geometry("neg-lockup.svg", overlap_masked, 2400.0, 1024.0)
        self.assertGreaterEqual(sum("negative stroke-width" in e for e in errs), 3, errs)
        self.assertTrue(any("lockup overlap gap=" in e for e in errs), errs)
        self.assertTrue(any("wordmark overflows canvas" in e for e in errs), errs)

        # Invalid negative inline style preserves positive XML attribute or earlier style declaration.
        fallback_svg = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2400 1024">'
            '<rect x="100" y="100" width="600" height="600" fill="#FFFFFF" stroke-width="500" style="stroke-width: -1"/>'
            '<g id="wordmark"><path d="M 800 200 L 2350 200 L 2350 600 L 800 600 Z" '
            'style="stroke-width: 300; stroke-width: -1"/></g></svg>'
        )
        fb_errs = cba._check_lockup_geometry("fb.svg", fallback_svg, 2400.0, 1024.0)
        self.assertEqual(sum("negative stroke-width '-1'" in e for e in fb_errs), 2, fb_errs)
        self.assertTrue(any("lockup overlap gap=" in e for e in fb_errs), fb_errs)
        self.assertTrue(any("wordmark overflows canvas" in e for e in fb_errs), fb_errs)

        # Wide lockup geometry: negative stroke-width on tile/wordmark cannot mask gap/overflow.
        wide_masked = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" width="900" height="240" viewBox="0 0 900 240" aria-label="Automatest">'
            '<g transform="translate(24,24) scale(0.1875)">'
            '<rect x="16" y="16" width="992" height="992" fill="#FFFFFF" stroke-width="-500"/>'
            "</g>"
            '<g transform="translate(240,170) scale(0.14,-0.14)" stroke-width="-500">'
            '<path d="M 0 0 L 5000 0 L 5000 500 L 0 500 Z" style="stroke-width: -300"/>'
            "</g></svg>"
        )
        w_errs = cba._check_wide_lockup_geometry("neg-wide.svg", wide_masked, 900.0, 240.0, "Automatest")
        self.assertGreaterEqual(sum("negative stroke-width" in e for e in w_errs), 3, w_errs)
        self.assertTrue(any("wide lockup optical gap=" in e for e in w_errs), w_errs)
        self.assertTrue(any("wordmark overflows canvas" in e for e in w_errs), w_errs)

        # Non-lockup SVG also rejects negative stroke-width via _audit_svg_tree.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(text.replace("</svg>", '<rect width="10" height="10" style="stroke-width: -1"/></svg>'), encoding="utf-8")
            s_errs = cba.check_repo(root)
            self.assertTrue(any("negative stroke-width '-1'" in e for e in s_errs), s_errs)

        # Positive: zero stroke-width remains valid.
        zero_ok = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2400 1024">'
            '<rect x="100" y="100" width="600" height="600" fill="#FFFFFF" stroke-width="0"/>'
            '<g id="wordmark"><path d="M 800 200 L 1800 200 L 1800 600 L 800 600 Z" style="stroke-width: 0"/></g>'
            "</svg>"
        )
        self.assertEqual(cba._check_lockup_geometry("zero.svg", zero_ok, 2400.0, 1024.0), [])

    def test_md_url_normalization_percent_traversal_and_overlap_dedup(self) -> None:
        # Linear-time regression check for _ASSET_URL_RE on pathological repeated slashes.
        t0 = time.monotonic()
        pathological = "//raw.githubusercontent.com/AutomatestHQ/.github/" + "/" * 5000 + "x"
        m_lin = cba._ASSET_URL_RE.search(pathological)
        self.assertIsNotNone(m_lin)
        self.assertIsNone(cba._parse_raw_asset_url(m_lin.group(3)))
        self.assertLess(time.monotonic() - t0, 0.5)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            rd = root / "README.md"
            rd.write_text(
                rd.read_text(encoding="utf-8")
                + "\n![bs1](https:\\\\raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/hero-light.png)\n"
                + "![bs2](https:/\\raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/bs-missing.png)\n"
                + "![bs3](\\\\raw.githubusercontent.com\\AutomatestHQ\\.github\\main\\profile\\assets\\hero-light.png)\n"
                + "![ss1](https:/raw.githubusercontent.com/AutomatestHQ/.github/dev/profile/assets/hero-light.png)\n"
                + "![ss2](https:%2f%2fraw.githubusercontent.com/AutomatestHQ/.github/dev/profile/assets/hero-light.png)\n"
                + "![dot1](http://raw.githubusercontent.com/AutomatestHQ/.github/dev/profile/./assets/dot1-missing.png)\n"
                + "![dot2](https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/foo/../assets/dot2-missing.png)\n"
                + "![dot3](https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile%2f.%2fassets/dot3-missing.png)\n"
                + "![dot4](https://raw.githubusercontent.com/AutomatestHQ/./.github/main/profile/assets/dot4-missing.png)\n"
                + "![dotl1](profile/./assets/dotl1-missing.png)\n"
                + "![dotl2](profile/foo/../assets/dotl2-missing.png)\n"
                + "![emp](https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile//assets/)\n"
                + "![dup1](https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile//assets/hero-light.png)\n"
                + "![dup2](profile//assets/hero-light.png)\n"
                + "![dup3](profile/assets//hero-light.png)\n"
                + "![dup4](.\\profile/assets/hero-light.png)\n"
                + "see `profile//assets/` and `.\\profile/assets/`\n"
                + "![pct1](profile/assets/%2f..%2fREADME.md)\n"
                + "![pct2](profile/assets%2f..%2fREADME.md)\n"
                + "![pct3](profile/assets/fonts%2f..%2fhero-light.png)\n"
                + "![pct4](profile/assets/hero-light.png%2f..%2f..%2fREADME.md)\n"
                + "![pct5](profile/assets/%252f..%252fREADME.md)\n"
                + "![pct6](profile/assets/hero-light.png%00.png)\n"
                + "![pct7](https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/%2f..%2fREADME.md)\n"
                + "![pr](//raw.githubusercontent.com/AutomatestHQ/.github/dev/profile/assets/pr-dedup-missing.png)\n"
                + "`https://example.com``profile/assets/bt-missing.png`\n"
                + "![ext](https://example.com/profile/assets/not-our-local-asset.png)\n",
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertEqual(sum("raw asset URL must use https:// for hero-light.png" in e for e in errs), 4, errs)
            self.assertEqual(sum("raw asset URL uses non-main ref 'dev' for hero-light.png" in e for e in errs), 2, errs)
            self.assertTrue(any("raw asset URL must use https:// for bs-missing.png" in e for e in errs), errs)
            self.assertTrue(any("broken asset reference bs-missing.png" in e for e in errs), errs)
            # Dot-segment raw and local bypasses caught.
            self.assertTrue(any("raw asset URL must use https:// for dot1-missing.png" in e for e in errs), errs)
            self.assertTrue(any("raw asset URL uses non-main ref 'dev' for dot1-missing.png" in e for e in errs), errs)
            for tag in ("dot1-missing.png", "dot2-missing.png", "dot3-missing.png", "dot4-missing.png"):
                self.assertTrue(any(f"non-canonical asset reference {tag}" in e for e in errs), errs)
                self.assertTrue(any(f"broken asset reference {tag}" in e for e in errs), errs)
            for tag in ("dotl1-missing.png", "dotl2-missing.png"):
                self.assertTrue(any(f"non-canonical local asset reference {tag}" in e for e in errs), errs)
                self.assertTrue(any(f"broken local asset reference {tag}" in e for e in errs), errs)
            self.assertTrue(any("broken asset reference /AutomatestHQ/.github/main/profile//assets/" in e for e in errs), errs)
            # Deduplication: raw URLs must NOT also be reported as local asset references.
            self.assertFalse(any("broken local asset reference bs-missing.png" in e for e in errs), errs)
            self.assertTrue(any("broken asset reference pr-dedup-missing.png" in e for e in errs), errs)
            self.assertFalse(any("broken local asset reference pr-dedup-missing.png" in e for e in errs), errs)
            # Non-canonical duplicate slashes & backslashes rejected (exact counts verify dedup of dup1).
            self.assertEqual(sum("non-canonical asset reference hero-light.png" in e for e in errs), 2, errs)
            self.assertEqual(sum("non-canonical local asset reference hero-light.png" in e for e in errs), 2, errs)
            self.assertTrue(any("non-canonical local asset reference /hero-light.png" in e for e in errs), errs)
            self.assertTrue(any("non-canonical local asset reference profile//assets/" in e for e in errs), errs)
            self.assertTrue(any("non-canonical local asset reference .\\profile/assets/" in e for e in errs), errs)
            # Percent-encoded traversal & null-byte rejected cleanly.
            self.assertTrue(any("forbidden percent-encoded local asset reference %2f..%2fREADME.md" in e for e in errs), errs)
            self.assertTrue(any("forbidden percent-encoded local asset reference ..%2fREADME.md" in e for e in errs), errs)
            self.assertTrue(any("forbidden percent-encoded local asset reference fonts%2f..%2fhero-light.png" in e for e in errs), errs)
            self.assertTrue(any("forbidden percent-encoded local asset reference hero-light.png%2f..%2f..%2fREADME.md" in e for e in errs), errs)
            self.assertTrue(any("forbidden percent-encoded local asset reference %252f..%252fREADME.md" in e for e in errs), errs)
            self.assertTrue(any("forbidden percent-encoded local asset reference hero-light.png%00.png" in e for e in errs), errs)
            self.assertTrue(any("forbidden percent-encoded asset reference %2f..%2fREADME.md" in e for e in errs), errs)
            # Backtick-adjacent URL does not swallow adjacent local ref; external URL ignored.
            self.assertTrue(any("broken local asset reference bt-missing.png" in e for e in errs), errs)
            self.assertFalse(any("not-our-local-asset.png" in e for e in errs), errs)

    def test_important_css_whitespace_only(self) -> None:
        # Positive: CSS whitespace [ \t\r\n\f] is accepted.
        self.assertEqual(
            cba._parse_style("fill: #00335C; fill: #FFFFFF ! \t\r\n\f important \f"),
            {"fill": "#FFFFFF"},
        )
        val, imp, errs = cba._split_css_important("'JetBrains Mono' !\f\timportant\r\n")
        self.assertEqual((val, imp, errs), ("'JetBrains Mono'", True, []))

        # Negative: vertical tab (\v) and NBSP (\xa0) are NOT CSS whitespace.
        for bad_imp in (
            "fill: #00335C; fill: #FFFFFF !\vimportant",
            "fill: #00335C; fill: #FFFFFF !important\v",
            "fill: #00335C; fill: #FFFFFF !\xa0important",
            "fill: #00335C; fill: #FFFFFF !important\xa0",
        ):
            with self.subTest(bad_imp=bad_imp):
                self.assertEqual(cba._parse_style(bad_imp), {"fill": "#00335C"})

        for bad_css in ("'JetBrains Mono' !\vimportant", "'JetBrains Mono' !important\xa0"):
            with self.subTest(bad_css=bad_css):
                _, imp_flag, _ = cba._split_css_important(bad_css)
                self.assertFalse(imp_flag)

    def test_inline_svg_outline_color_and_workflow_if_not_cancelled(self) -> None:
        self.assertIn("outline-color", cba.COLOR_ATTRS)
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(
                text.replace(
                    "</svg>",
                    '<rect width="10" height="10" style="outline-color: #FFFFFF"/>'
                    '<rect width="10" height="10" style="outline-color: #06080D"/>'
                    '<rect width="10" height="10" outline-color="rgb(6, 8, 13)"/>'
                    '<rect width="10" height="10" style="outline: 1px solid #06080D"/>'
                    "</svg>",
                ),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertEqual(sum("banned legacy hex #06080D" in e for e in errs), 3, errs)

        wf_path = REPO_ROOT / ".github" / "workflows" / "brand-assets.yml"
        steps = _parse_workflow_steps(wf_path.read_text(encoding="utf-8"))
        setup_idx = next(i for i, st in enumerate(steps) if st.get("id") == "setup-python")
        self.assertTrue(steps[setup_idx].get("uses", "").startswith("actions/setup-python@"))
        step_idx = next(
            i for i, st in enumerate(steps) if st.get("name") == "Run brand-asset validator unit tests"
        )
        self.assertLess(setup_idx, step_idx)
        self.assertEqual(
            steps[step_idx].get("if"),
            "${{ !cancelled() && steps.setup-python.outcome == 'success' }}",
        )
        self.assertEqual(steps[step_idx].get("run"), "python3 -m unittest discover -s .github/scripts -v")

    def test_workflow_step_block_parser_tolerates_comments_blanks_and_key_order(self) -> None:
        sample = """
jobs:
  verify:
    steps:
      # comment before step
      - uses: actions/setup-python@deadbeef

        # reordered id after uses
        id: setup-python
      - run: python3 -m unittest discover -s .github/scripts -v
        if: ${{ !cancelled() && steps.setup-python.outcome == 'success' }}
        name: Run brand-asset validator unit tests
"""
        steps = _parse_workflow_steps(sample)
        self.assertEqual(len(steps), 2)
        self.assertEqual(steps[0]["id"], "setup-python")
        self.assertTrue(steps[0]["uses"].startswith("actions/setup-python@"))
        self.assertEqual(steps[1]["name"], "Run brand-asset validator unit tests")
        self.assertEqual(steps[1]["if"], "${{ !cancelled() && steps.setup-python.outcome == 'success' }}")
        self.assertEqual(steps[1]["run"], "python3 -m unittest discover -s .github/scripts -v")

    def test_unitless_float_underscores_css_whitespace_and_path_tokens(self) -> None:
        for raw, exp in (
            ("0", 0.0),
            (" \t\r\n\f 24.5 \f", 24.5),
            ("-3.25e1", -32.5),
        ):
            with self.subTest(valid_float=raw):
                self.assertEqual(cba._parse_float(raw), exp)

        for bad_float in ("", "   ", "10px", "2_400", "1.0_0", "nan", "inf", "\v10", "10\v", "\xa010", "10\xa0"):
            with self.subTest(invalid_float=bad_float):
                with self.assertRaises(ValueError):
                    cba._parse_float(bad_float)

        for valid_num, exp in (("\t\r\n\f10px\f", 10.0), (" 24.5PX ", 24.5)):
            with self.subTest(valid_num=valid_num):
                self.assertEqual(cba._parse_num(valid_num), exp)

        for bad_num in ("\v10", "10\v", "\xa010", "10\xa0", "10\vpx", "10\xa0px", "10px\v", "10px\xa0"):
            with self.subTest(invalid_num_ws=bad_num):
                with self.assertRaises(ValueError):
                    cba._parse_num(bad_num)

        for bad_tf in (
            "translate(2_4,2_4)",
            "scale(1_0)",
            "matrix(1,0,0,1,2_4,0)",
            "translate(24px,0)",
            "translate(\v24,0)",
            "translate(\xa024,0)",
        ):
            with self.subTest(invalid_tf=bad_tf):
                with self.assertRaises(ValueError):
                    cba._parse_transform(bad_tf)

        for bad_col in (
            "rgba(2_55,2_55,2_55,1.0_0)",
            "rgb(1_0, 20, 30)",
            "rgb(1_0%, 20%, 30%)",
            "rgba(10, 20, 30, 0.5_0)",
            "hsl(1_20deg, 50%, 50%)",
            "hsla(120, 5_0%, 50%, 0.5)",
            "rgb(10px, 20, 30)",
        ):
            with self.subTest(invalid_color=bad_col):
                cols, errs = cba._normalize_colors_with_alpha(bad_col)
                self.assertEqual(cols, [])
                self.assertTrue(errs, f"expected error for {bad_col}")

        bad_lockup = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2_400 1_024">'
            '<rect x="100" y="100" width="600" height="600" fill="#FFFFFF"/>'
            '<g id="wordmark"><path d="M 800 200 L 1800 200 L 1800 600 L 800 600 Z"/></g></svg>'
        )
        self.assertTrue(
            any("lockup viewBox" in e for e in cba._check_lockup_geometry("u.svg", bad_lockup, 2400.0, 1024.0))
        )

        bad_wide = ET.fromstring(
            '<svg xmlns="http://www.w3.org/2000/svg" width="962.2" height="240" viewBox="0 0 962_2 240" aria-label="Automatest">'
            '<g transform="translate(24,24) scale(0.1875)"><rect x="16" y="16" width="992" height="992" fill="#FFFFFF"/></g>'
            '<g transform="translate(283.2,170.4) scale(0.14,-0.14)"><path d="M 0 0 L 100 0 L 100 100 Z"/></g></svg>'
        )
        self.assertTrue(
            any(
                "wide lockup viewBox" in e
                for e in cba._check_wide_lockup_geometry("w.svg", bad_wide, 962.2, 240.0, "Automatest")
            )
        )

        self.assertEqual(cba._path_bbox("M10-20L30,40Z", cba.IDENTITY), (10.0, -20.0, 30.0, 40.0))
        for bad_d in ("M 1_0 20 L 30 40 Z", "M 10 2_0 L 30 40 Z", "M 10\v20 L 30 40 Z", "M 10\xa020 L 30 40 Z"):
            with self.subTest(invalid_path=bad_d):
                with self.assertRaises(ValueError):
                    cba._path_bbox(bad_d, cba.IDENTITY)

    def test_parse_num_rejects_underscores(self) -> None:
        for raw, exp in (
            ("0", 0.0),
            ("10", 10.0),
            ("-5.5", -5.5),
            ("+12.5", 12.5),
            ("10px", 10.0),
            (" 24.5PX ", 24.5),
            ("1e2", 100.0),
        ):
            with self.subTest(valid=raw):
                self.assertEqual(cba._parse_num(raw), exp)

        for raw in ("1_0", "1_000", "1_0px", "1.5_0", "1e1_0", "_1", "1_", "10_px"):
            with self.subTest(invalid_underscore=raw):
                with self.assertRaisesRegex(ValueError, "invalid number \\(underscore\\)"):
                    cba._parse_num(raw)

        for raw in ("nan", "inf", "-inf", "NaNpx"):
            with self.subTest(non_finite=raw):
                with self.assertRaisesRegex(ValueError, "non-finite"):
                    cba._parse_num(raw)

        # End-to-end via check_repo: underscore in stroke-width, inline style stroke-width, and SVG width.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(text.replace("</svg>", '<rect width="10" height="10" stroke-width="1_0"/></svg>'), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertEqual(sum("invalid stroke-width '1_0'" in e for e in errs), 1, errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(text.replace("</svg>", '<rect width="10" height="10" style="stroke-width: 1_0"/></svg>'), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertEqual(sum("invalid stroke-width '1_0'" in e for e in errs), 1, errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            text = svg.read_text(encoding="utf-8")
            svg.write_text(text.replace('width="1024"', 'width="1_000"', 1), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("symbol-primary.svg: invalid width/height attributes" in e for e in errs), errs)

    def test_check_repo_deduplicates_lockup_stroke_width_errors(self) -> None:
        # Standard lockup (lockup-light.svg): 1 invalid, 1 negative, 2 distinct elements, geometry preserved.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "lockup-light.svg"
            base = svg.read_text(encoding="utf-8")
            svg.write_text(base.replace('stroke-width="16"', 'stroke-width="1_0"', 1), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertEqual(sum("invalid stroke-width '1_0'" in e for e in errs), 1, errs)

            svg.write_text(base.replace('stroke-width="16"', 'stroke-width="-1"', 1), encoding="utf-8")
            errs_neg = cba.check_repo(root)
            self.assertEqual(sum("negative stroke-width '-1'" in e for e in errs_neg), 1, errs_neg)

            svg.write_text(
                base.replace('stroke-width="16"', 'stroke-width="-1"', 1).replace('stroke-width="12"', 'stroke-width="-2"', 1),
                encoding="utf-8",
            )
            errs_two = cba.check_repo(root)
            self.assertEqual(sum("negative stroke-width" in e for e in errs_two), 2, errs_two)
            self.assertEqual(sum("negative stroke-width '-1'" in e for e in errs_two), 1, errs_two)
            self.assertEqual(sum("negative stroke-width '-2'" in e for e in errs_two), 1, errs_two)

            # Identical offending value on two distinct elements must stay count == 2 (no global string dedup).
            svg.write_text(
                base.replace('stroke-width="16"', 'stroke-width="-1"', 1).replace('stroke-width="12"', 'stroke-width="-1"', 1),
                encoding="utf-8",
            )
            errs_same = cba.check_repo(root)
            self.assertEqual(sum("negative stroke-width '-1'" in e for e in errs_same), 2, errs_same)

            # P1 regression: <style> itself and child elements inside <style> are audited for stroke-width.
            svg.write_text(base.replace("</svg>", '<style stroke-width="-1"></style></svg>'), encoding="utf-8")
            errs_style_self = cba.check_repo(root)
            self.assertEqual(sum("negative stroke-width '-1'" in e for e in errs_style_self), 1, errs_style_self)

            svg.write_text(base.replace("</svg>", '<style><rect stroke-width="-1"/></style></svg>'), encoding="utf-8")
            errs_style_child = cba.check_repo(root)
            self.assertEqual(sum("negative stroke-width '-1'" in e for e in errs_style_child), 1, errs_style_child)

            # Fallback positive stroke-width still triggers overlap detection while reporting error once.
            svg.write_text(
                base.replace('stroke-width="16"', 'stroke-width="800" style="stroke-width: -1"', 1),
                encoding="utf-8",
            )
            errs_geo = cba.check_repo(root)
            self.assertEqual(sum("negative stroke-width '-1'" in e for e in errs_geo), 1, errs_geo)
            self.assertTrue(any("lockup overlap gap=" in e for e in errs_geo), errs_geo)

        # Wide lockup (automatest-lockup-dark.svg): 1 invalid, 1 negative, 2 distinct elements, geometry preserved.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "automatest-lockup-dark.svg"
            base = svg.read_text(encoding="utf-8")
            svg.write_text(base.replace('stroke-width="18"', 'stroke-width="1_0"', 1), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertEqual(sum("invalid stroke-width '1_0'" in e for e in errs), 1, errs)

            svg.write_text(base.replace('stroke-width="18"', 'stroke-width="-1"', 1), encoding="utf-8")
            errs_neg = cba.check_repo(root)
            self.assertEqual(sum("negative stroke-width '-1'" in e for e in errs_neg), 1, errs_neg)

            svg.write_text(
                base.replace('stroke-width="18"', 'stroke-width="-1"', 1).replace(
                    '<path fill="#F8FAFC"', '<path stroke-width="-2" fill="#F8FAFC"', 1
                ),
                encoding="utf-8",
            )
            errs_two = cba.check_repo(root)
            self.assertEqual(sum("negative stroke-width" in e for e in errs_two), 2, errs_two)
            self.assertEqual(sum("negative stroke-width '-1'" in e for e in errs_two), 1, errs_two)
            self.assertEqual(sum("negative stroke-width '-2'" in e for e in errs_two), 1, errs_two)

            # Identical offending value on two distinct elements must stay count == 2 (no global string dedup).
            svg.write_text(
                base.replace('stroke-width="18"', 'stroke-width="-1"', 1).replace(
                    '<path fill="#F8FAFC"', '<path stroke-width="-1" fill="#F8FAFC"', 1
                ),
                encoding="utf-8",
            )
            errs_same = cba.check_repo(root)
            self.assertEqual(sum("negative stroke-width '-1'" in e for e in errs_same), 2, errs_same)

            # Fallback positive stroke-width still triggers optical gap detection while reporting error once.
            svg.write_text(
                base.replace('stroke-width="18"', 'stroke-width="1000" style="stroke-width: -1"', 1),
                encoding="utf-8",
            )
            errs_geo = cba.check_repo(root)
            self.assertEqual(sum("negative stroke-width '-1'" in e for e in errs_geo), 1, errs_geo)
            self.assertTrue(any("wide lockup optical gap=" in e for e in errs_geo), errs_geo)

    def test_profile_readme_contract_wordmark_and_hardened_checks(self) -> None:
        self.assertIn("automatest-wordmark.svg", cba.CALIBER_EXTRA_SVGS)
        readme = (REPO_ROOT / "profile" / "README.md").read_text(encoding="utf-8")
        self.assertIn("Python 3.11+", readme)
        self.assertIn("10 Coding Hosts", readme)
        self.assertNotIn("Python 3.14+", readme)
        self.assertNotIn("8+ Coding Hosts", readme)
        for host in (
            "Claude Code", "Codex", "Grok CLI", "GitHub Copilot CLI", "OpenCode",
            "Antigravity", "Cursor", "Gemini CLI", "Grok Bot", "OpenBot",
        ):
            self.assertIn(host, readme)
        self.assertIn("Chaos Hub On-Prem", readme)
        self.assertNotIn("github.com/AutomatestHQ/chaos-hub", readme)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            (root / "profile" / "assets" / "automatest-wordmark.svg").unlink()
            errs = cba.check_repo(root)
            self.assertTrue(any("automatest-wordmark.svg: required Caliber Duo SVG missing" in e for e in errs), errs)

        # Valid relative refs, data: URI srcset commas, and commented-out tags pass cleanly.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            rd = root / "README.md"
            rd.write_text(
                rd.read_text(encoding="utf-8")
                + '\n<img src="profile/assets/hero-light.png" alt="ok">\n'
                + '![ok](./profile/assets/hero-dark.png)\n'
                + '<img srcset="data:image/png;base64,iVBORw0KGgo= 1x, profile/assets/hero-light.png 2x" alt="ok">\n',
                encoding="utf-8",
            )
            p = root / "profile" / "README.md"
            p.write_text(
                p.read_text(encoding="utf-8")
                + '\n<!-- <img src="assets/missing-commented.png"> -->\n',
                encoding="utf-8",
            )
            self.assertEqual(cba.check_repo(root), [])

        # Caliber v2.1 profile/README.md rejects <picture>/<source>, anchor whitespace, static PNGs, bad lockup height, and missing hero GIFs.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            p = root / "profile" / "README.md"
            p.write_text(
                p.read_text(encoding="utf-8")
                .replace("hero-dark.gif#gh-dark-mode-only", "hero-dark.png#gh-dark-mode-only")
                .replace("</a><a href=\"https://github.com/AutomatestHQ/shaft#gh-dark-mode-only\"", "</a> <a href=\"https://github.com/AutomatestHQ/shaft#gh-dark-mode-only\"")
                .replace('height="40"', 'height="48"', 1)
                + '\n<picture><source srcset="x"></picture>\n',
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("forbidden <picture>/<source> tag" in e for e in errs), errs)
            self.assertTrue(any("whitespace forbidden between paired" in e for e in errs), errs)
            self.assertTrue(any("missing hero GIF reference 'hero-dark.gif'" in e for e in errs), errs)
            self.assertTrue(any("forbidden static image embed" in e for e in errs), errs)
            self.assertTrue(any("lockup height must be 72 or 40" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            p = root / "profile" / "README.md"
            p.write_text(
                p.read_text(encoding="utf-8")
                + '\n<img src="assets/missing-rel.png" alt="bad">\n'
                + '<img src="assets\\hero-light.png" alt="bs">\n'
                + '<img src="assets/hero-light.png" srcset="assets/missing-2nd.png 2x">\n'
                + '<img title="a > b" src="assets/missing-gt.png">\n'
                + '<img src="profile/assets/hero-light.png" alt="wrong-base">\n'
                + '<img src="profile/missing.png" alt="no-assets">\n'
                + '<source srcset="./assets/missing-srcset.svg 1x">\n'
                + '![bad](assets/missing-md.png)\n'
                + '![logo [v2]](assets/missing-nested.png)\n'
                + '![paren](assets/missing(1).png)\n'
                + '![missing][refimg]\n'
                + '[refimg]: assets/missing-ref.png\n'
                + '![trav](../README.md)\n'
                + '<img src="https://github.com/AutomatestHQ/.github//raw/main/profile/assets/missing-blob.png">\n'
                + '<img src="https://github.com/AutomatestHQ/%2egithub/raw/main/profile/assets/missing-pct.png">\n'
                + '<img src="https://evil@github.com/AutomatestHQ/.github/raw/main/profile/assets/hero-light.png">\n'
                + '<img src="https://github.com/AutomatestHQ/.github/blob/dev/profile/assets/hero-light.png">\n'
                + '<img src="https://github.com/AutomatestHQ/.github/blob/main/profile/assets/hero-light.png">\n'
                + '<img src="https://github.com/AutomatestHQ/.github\\blob\\main\\profile\\assets\\hero-light.png">\n'
                + '<img src="https://github.com/AutomatestHQ/.github/raw/refs/heads/dev/profile/assets/hero-light.png">\n'
                + '<img src="https://github.com/AutomatestHQ/.github/raw/main/foo/../profile/assets/missing-dot.png">\n'
                + '<img src="https://evil%2f@github.com/AutomatestHQ/.github/raw/main/profile/assets/hero-light.png">\n'
                + 'foo ![unclosed\n![after-unclosed](assets/missing-after-unclosed.png)\n'
                + '![shortcut]\n[shortcut]: assets/missing-shortcut.png\n'
                + '<img src="https://img.shields.io/badge/a-b-005596?logoColor=06080D">\n'
                + '<img src="https://img.shields.io/badge/a-b?color=%23%30%36%30%38%30%44">\n'
                + '<img src="https://img.shields.io/badge/a-b?color=&#x23;474747">\n'
                + '<img src="https://img.shields.io/badge/a-b?logoColor=%200A6FBF">\n'
                + '<img src="https://img.shields.io/badge/a-b?color=rgb(16,20,28)">\n'
                + '<img src="https://img.shields.io/badge/a-b?colorA=00796B&colorB=526378">\n',
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            for needle in (
                "broken relative image link assets/missing-rel.png",
                "broken relative image link assets\\hero-light.png",
                "broken relative image link assets/missing-2nd.png",
                "broken relative image link assets/missing-gt.png",
                "broken relative image link profile/assets/hero-light.png",
                "broken relative image link profile/missing.png",
                "broken relative image link ./assets/missing-srcset.svg",
                "broken relative image link assets/missing-md.png",
                "broken relative image link assets/missing-nested.png",
                "broken relative image link assets/missing(1).png",
                "broken relative image link assets/missing-ref.png",
                "broken relative image link ../README.md",
                "broken asset reference missing-blob.png",
                "non-canonical asset reference missing-blob.png",
                "broken asset reference missing-pct.png",
                "raw asset URL must use https:// for hero-light.png",
                "non-main ref 'dev' for hero-light.png",
                "blob/ image URL missing ?raw=true for hero-light.png",
                "non-main ref 'refs/heads/dev' for hero-light.png",
                "broken asset reference missing-dot.png",
                "broken relative image link assets/missing-after-unclosed.png",
                "broken relative image link assets/missing-shortcut.png",
                "disallowed hex #06080D",
                "disallowed hex #474747",
                "disallowed hex #0A6FBF",
                "disallowed hex #10141C",
                "disallowed hex #00796B",
                "disallowed hex #526378",
            ):
                self.assertTrue(any(needle in e for e in errs), f"missing {needle!r} in {errs}")
            # Both logoColor=06080D and percent-encoded color=%23... trigger independently.
            self.assertEqual(sum("disallowed hex #06080D" in e for e in errs), 2, errs)

        for priv_url in (
            "https://github.com/AutomatestHQ/chaos-hub",
            "git@github.com:AutomatestHQ/chaos-hub.git",
            "https://raw.githubusercontent.com/AutomatestHQ/chaos-hub/main/README.md",
            "https://api.github.com/repos/AutomatestHQ/chaos-hub",
            "https://github.com/AutomatestHQ%2fchaos%2dhub",
            "https://github.com//AutomatestHQ//chaos-hub",
            "https://github.com:443/AutomatestHQ/chaos-hub",
            "https://raw.githubusercontent.com:443/AutomatestHQ/chaos-hub/main/README.md",
            "https://api.github.com:443/repos/AutomatestHQ/chaos-hub",
        ):
            with self.subTest(priv_url=priv_url), tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo(Path(tmp))
                p = root / "profile" / "README.md"
                p.write_text(p.read_text(encoding="utf-8") + f"\n{priv_url}\n", encoding="utf-8")
                errs = cba.check_repo(root)
                self.assertTrue(any("forbidden private repository URL AutomatestHQ/chaos-hub" in e for e in errs), (priv_url, errs))

        # Benign chaos-hub-docs / lockup name must NOT false-positive.
        self.assertFalse(cba._has_private_repo_url("https://github.com/AutomatestHQ/chaos-hub-docs"))
        self.assertFalse(cba._has_private_repo_url("chaos-hub-lockup-light.svg"))

        # Linear-time regression check on pathological repeated inputs.
        t0 = time.monotonic()
        cba._extract_image_targets("![" + "[a" * 2000)
        cba._extract_image_targets('<img ' + 'a="1" ' * 2000)
        cba._iter_github_asset_urls("https://github.com/AutomatestHQ/.github/" + "%2f" * 1000 + "a" * 1000)
        cba._split_srcset("a," * 20000)
        self.assertLess(time.monotonic() - t0, 0.5)

    def test_chaos_vr_assets_and_space_separated_naming_contract(self) -> None:
        self.assertEqual(cba.CALIBER_CANONICAL_NAMES.get("chaos-vr"), "Chaos VR")
        for req_svg in (
            "chaosvr-symbol.svg",
            "chaos-vr-symbol-light.svg",
            "chaos-vr-symbol-dark.svg",
            "chaos-vr-favicon-32.svg",
        ):
            self.assertIn(req_svg, cba.CALIBER_EXTRA_SVGS)

        readme = (REPO_ROOT / "profile" / "README.md").read_text(encoding="utf-8")
        for prod_name in cba.CHAOS_CANONICAL_PRODUCT_NAMES:
            self.assertIn(prod_name, readme)
        self.assertIn("profile/assets/chaos-vr-lockup-dark.svg", readme)
        self.assertIn("profile/assets/chaos-vr-lockup-light.svg", readme)

        # Reject #005596 and missing Voxel Emerald accents in Chaos VR lockups & symbols.
        for fname in (
            "chaos-vr-lockup-light.svg",
            "chaos-vr-lockup-dark.svg",
            "chaosvr-symbol.svg",
            "chaos-vr-symbol-light.svg",
            "chaos-vr-symbol-dark.svg",
            "chaos-vr-favicon-32.svg",
        ):
            with self.subTest(sapphire=fname), tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo(Path(tmp))
                svg = root / "profile" / "assets" / fname
                orig = svg.read_text(encoding="utf-8")
                target_hex = "#64748B" if fname == "chaos-vr-symbol-dark.svg" else "#00335C"
                svg.write_text(orig.replace(target_hex, "#005596", 1), encoding="utf-8")
                errs = cba.check_repo(root)
                self.assertTrue(any("Chaos* SVG must not contain #005596" in e for e in errs), errs)

        # Tampered data-product="shaft" on chaosvr-symbol.svg still rejects #005596 via canonical_product.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "chaosvr-symbol.svg"
            svg.write_text(
                svg.read_text(encoding="utf-8")
                .replace('data-product="chaos-vr"', 'data-product="shaft"', 1)
                .replace("#00335C", "#005596", 1),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("Chaos* SVG must not contain #005596" in e for e in errs), errs)
            self.assertTrue(any("mismatches filename brand 'chaos-vr'" in e for e in errs), errs)

        for missing_hex in ("#3C8527", "#4ADE32"):
            with self.subTest(missing_hex=missing_hex), tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo(Path(tmp))
                svg = root / "profile" / "assets" / "chaos-vr-lockup-dark.svg"
                svg.write_text(svg.read_text(encoding="utf-8").replace(missing_hex, "#FFFFFF"), encoding="utf-8")
                errs = cba.check_repo(root)
                self.assertTrue(any(f"missing required color {missing_hex}" in e for e in errs), errs)

        # Reject hidden, <defs>, and zero-alpha decoy paths in Chaos VR symbols.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "chaos-vr-symbol-light.svg"
            decoy = (
                '<!-- SPDX-License-Identifier: MIT -->\n'
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024" '
                'role="img" aria-label="Chaos VR Green Lantern Voxel Emerald emblem (light)" data-geometry="caliber-v1" '
                'data-product="chaos-vr" data-adaptive-layer="72dp" data-adaptive-transform="translate(18,18) scale(0.0703125)">'
                '<defs><path d="M240 208L848 272Z" fill="#3C8527"/></defs>'
                '<path d="M240 208L848 272Z" display="none" fill="#3C8527"/>'
                '<path d="M448 480L576 480L576 544L448 544Z" fill="#4ADE3200"/>'
                '<path d="M448 480L576 480L576 544L448 544Z" fill="rgba(74,222,50,0)"/>'
                '<path d="M480 480L544 480L544 544L480 544Z" fill="#526378"/>'
                "</svg>"
            )
            svg.write_text(decoy, encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("missing required color #3C8527" in e for e in errs), errs)
            self.assertTrue(any("missing required color #4ADE32" in e for e in errs), errs)
            self.assertTrue(any("Chaos VR adaptive max_r=" in e for e in errs), errs)

        # Reject inner <g> transform shrinking, lockup emblem <g> transform tampering, viewBox tampering, and shear/rotation.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "chaos-vr-symbol-light.svg"
            txt = svg.read_text(encoding="utf-8")
            idx = txt.find("<path ")
            svg.write_text(txt[:idx] + '<g transform="translate(460.8,460.8) scale(0.1)">' + txt[idx:].replace("</svg>", "</g></svg>"), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("Chaos VR adaptive max_r=" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "chaos-vr-lockup-light.svg"
            svg.write_text(svg.read_text(encoding="utf-8").replace("translate(24,24) scale(0.1875)", "translate(20,24) scale(0.1875)", 1), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("Chaos VR lockup emblem <g> transform" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "chaosvr-symbol.svg"
            svg.write_text(svg.read_text(encoding="utf-8").replace('viewBox="0 0 1024 1024"', 'viewBox="0 0 2048 2048"', 1), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("Chaos VR viewBox" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "chaos-vr-symbol-dark.svg"
            # Sheared/rotated matrix centered at (54,54) must be rejected.
            svg.write_text(
                svg.read_text(encoding="utf-8").replace(
                    "translate(18,18) scale(0.0703125)",
                    "matrix(0.0703125,0.5,-0.5,0.0703125,274,-238)",
                ),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("data-adaptive-transform" in e for e in errs), errs)

        # Reject Chaos VR radius drift (too small < 28.5dp or exceeding 31.0dp) and tampered adaptive transform.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "chaosvr-symbol.svg"
            # Shrink all paths to a tiny box near center -> max_r < 28.5dp.
            shrunk = (
                '<!-- SPDX-License-Identifier: MIT -->\n'
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024" '
                'role="img" aria-label="Chaos VR app icon (1024x1024)" data-geometry="caliber-v1" '
                'data-product="chaos-vr" data-adaptive-layer="72dp" data-adaptive-transform="translate(18,18) scale(0.0703125)">'
                '<rect x="16" y="16" width="992" height="992" rx="220" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="16"/>'
                '<path d="M480 480L544 480L544 544L480 544Z" fill="#3C8527"/>'
                '<path d="M496 496L528 496L528 528L496 528Z" fill="#4ADE32"/>'
                "</svg>"
            )
            svg.write_text(shrunk, encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("Chaos VR adaptive max_r=" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "chaos-vr-symbol-light.svg"
            svg.write_text(
                svg.read_text(encoding="utf-8").replace("M240 208", "M20 20", 1),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("Chaos VR adaptive max_r=" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "chaos-vr-symbol-dark.svg"
            svg.write_text(
                svg.read_text(encoding="utf-8").replace("scale(0.0703125)", "scale(0.01)"),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("data-adaptive-transform" in e for e in errs), errs)

        # Reject missing Chaos VR assets.
        for missing_svg in ("chaos-vr-lockup-dark.svg", "chaosvr-symbol.svg", "chaos-vr-favicon-32.svg"):
            with self.subTest(missing=missing_svg), tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo(Path(tmp))
                (root / "profile" / "assets" / missing_svg).unlink()
                errs = cba.check_repo(root)
                self.assertTrue(any(missing_svg in e for e in errs), errs)

        # Reject joined CamelCase Chaos product names (including underscore-adjacent) in README.md, profile/README.md, and SVG metadata.
        for joined in ("ChaosControl", "ChaosTerminal", "ChaosVR", "ChaosHub", "ChaosEngine", "ChaosCut", "icon_ChaosVR", "ChaosControl_app"):
            with self.subTest(joined_readme=joined), tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo(Path(tmp))
                p = root / "profile" / "README.md"
                p.write_text(p.read_text(encoding="utf-8") + f"\n{joined}\n", encoding="utf-8")
                errs = cba.check_repo(root)
                self.assertTrue(any("non-canonical joined Chaos product name" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            rd = root / "README.md"
            rd.write_text(rd.read_text(encoding="utf-8") + "\nChaosEngine\n", encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("README.md: non-canonical joined Chaos product name 'ChaosEngine'" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "chaoscontrol-symbol.svg"
            svg.write_text(svg.read_text(encoding="utf-8").replace("Caliber Chaos Control", "Caliber ChaosControl", 1), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("non-canonical joined Chaos product name 'ChaosControl'" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "chaos-vr-lockup-light.svg"
            svg.write_text(svg.read_text(encoding="utf-8").replace('aria-label="Chaos VR"', 'aria-label="ChaosVR"', 1), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("non-canonical joined Chaos product name 'ChaosVR'" in e for e in errs), errs)

        # Reject missing or HTML-commented-only Chaos VR product name / lockup references in profile/README.md.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            p = root / "profile" / "README.md"
            p.write_text(
                p.read_text(encoding="utf-8")
                .replace("Chaos VR", "VR Player")
                .replace("chaos-vr-lockup-dark.svg", "chaos-cut-lockup-dark.svg")
                + "\n<!-- Chaos VR https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/chaos-vr-lockup-dark.svg -->\n",
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("missing canonical Chaos product name 'Chaos VR'" in e for e in errs), errs)
            self.assertTrue(any("missing Chaos VR lockup reference 'chaos-vr-lockup-dark.svg'" in e for e in errs), errs)

    def test_root_readme_dual_theme_guard(self) -> None:
        base_readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        cases = (
            ("picture_source", base_readme + '\n<picture><source srcset="x"></picture>\n', "README.md: forbidden <picture>/<source> tag"),
            ("standalone_source", base_readme + '\n<source srcset="profile/assets/hero-light.png">\n', "README.md: forbidden <picture>/<source> tag"),
            ("anchor_ws", base_readme.replace("</a><a href=\"https://www.automatest.org/#gh-dark-mode-only\"", "</a> <a href=\"https://www.automatest.org/#gh-dark-mode-only\""), "README.md: whitespace forbidden between paired"),
            ("missing_dark_anchor", base_readme.replace("#gh-dark-mode-only", "", 1), "README.md: missing paired #gh-light-mode-only/#gh-dark-mode-only anchors"),
            ("missing_dark_img", base_readme.replace('automatest-lockup-dark.svg#gh-dark-mode-only', 'automatest-lockup-dark.svg'), "README.md: missing paired #gh-light-mode-only/#gh-dark-mode-only image fragments"),
            ("unbalanced_anchor", base_readme + '\n<a href="https://www.automatest.org/#gh-light-mode-only">x</a>\n', "README.md: unbalanced #gh-light-mode-only (2) vs #gh-dark-mode-only (1) anchors"),
            ("unbalanced_img", base_readme + '\n<img src="profile/assets/automatest-lockup-light.svg#gh-light-mode-only" alt="x">\n', "README.md: unbalanced #gh-light-mode-only (2) vs #gh-dark-mode-only (1) image fragments"),
            ("commented_only", f"<!--\n{base_readme}\n-->\n# AutomatestHQ `.github`\n", "README.md: missing paired #gh-light-mode-only/#gh-dark-mode-only anchors"),
            ("fenced_only", f"```html\n{base_readme}\n```\n# AutomatestHQ `.github`\n", "README.md: missing paired #gh-light-mode-only/#gh-dark-mode-only anchors"),
            ("suffix_query", base_readme.replace("automatest.org/#gh-light-mode-only", "automatest.org/#gh-light-mode-only?v=1"), "README.md: trailing query string after #gh-*-mode-only"),
            (
                "cross_wired",
                base_readme.replace("automatest-lockup-light.svg#gh-light-mode-only", "TEMP_DARK").replace("automatest-lockup-dark.svg#gh-dark-mode-only", "automatest-lockup-light.svg#gh-light-mode-only").replace("TEMP_DARK", "automatest-lockup-dark.svg#gh-dark-mode-only"),
                "README.md: mismatched #gh-*-mode-only fragments",
            ),
            (
                "dark_then_light_ws",
                re.sub(
                    r"(<a\b[^>]*#gh-light-mode-only.*?</a>)(<a\b[^>]*#gh-dark-mode-only.*?</a>)",
                    r"\2 \1",
                    base_readme,
                    flags=re.S,
                ),
                "README.md: whitespace forbidden between paired",
            ),
        )
        for label, content, needle in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo(Path(tmp))
                (root / "README.md").write_text(content, encoding="utf-8")
                errs = cba.check_repo(root)
                self.assertTrue(any(needle in e for e in errs), (label, errs))

    def test_asset_manifest_sha256_parity_and_tamper_detection(self) -> None:
        manifest_path = REPO_ROOT / "profile" / "assets" / cba.ASSET_MANIFEST_FILE
        live_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(live_manifest, cba.build_asset_manifest(REPO_ROOT))
        self.assertEqual(live_manifest["schema"], cba.EXPECTED_ASSET_MANIFEST_SCHEMA)
        self.assertEqual(live_manifest["caliberSpec"], "2.1")
        self.assertEqual(live_manifest["bannedLegacyHexCount"], 33)

        # Tampered SVG without manifest update fails SHA-256 check deterministically.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            svg = root / "profile" / "assets" / "symbol-primary.svg"
            svg.write_text(svg.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("symbol-primary.svg SHA-256 mismatch" in e for e in errs), errs)

        # Unpinned extra asset under profile/assets/ fails deterministically.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            (root / "profile" / "assets" / "untracked.css").write_text("body{}\n", encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("unpinned hosted asset under profile/assets/: untracked.css" in e for e in errs), errs)

        # Manifest tampering (unsorted, wrong dims, non-compliant flag, missing file) fails deterministically.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            mpath = root / "profile" / "assets" / cba.ASSET_MANIFEST_FILE
            data = json.loads(mpath.read_text(encoding="utf-8"))
            data["assets"][0], data["assets"][1] = data["assets"][1], data["assets"][0]
            data["assets"][0]["caliberV21Compliant"] = False
            data["assets"][0]["width"] = 9999
            data["assets"].append({
                "path": "ghost.png",
                "type": "png",
                "bytes": 10,
                "sha256": "0" * 64,
                "width": 10,
                "height": 10,
                "caliberV21Compliant": True,
            })
            mpath.write_text(json.dumps(data), encoding="utf-8")
            errs = cba.check_repo(root)
            self.assertTrue(any("must be sorted deterministically" in e for e in errs), errs)
            self.assertTrue(any("caliberV21Compliant=true" in e for e in errs), errs)
            self.assertTrue(any("dimensions 9999x" in e for e in errs), errs)
            self.assertTrue(any("pinned asset missing on disk: ghost.png" in e for e in errs), errs)
            self.assertTrue(any("assetCount" in e for e in errs), errs)

    def test_png_banned_legacy_hex_pixel_rejection(self) -> None:
        clean_png = _make_rgb_png(4, 4, (0x00, 0x33, 0x5C))
        self.assertEqual(cba._check_png_banned_hexes(clean_png), [])
        banned_png = _make_rgb_png(4, 4, (0xE1, 0x1D, 0x48))
        self.assertEqual(cba._check_png_banned_hexes(banned_png), ["#E11D48"])

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            target = root / "profile" / "assets" / "automatest-logo-400x400.png"
            target.write_bytes(_make_rgb_png(400, 400, (0x8C, 0xC8, 0xFF)))
            _sync_asset_manifest(root)
            errs = cba.check_repo(root)
            self.assertTrue(any("automatest-logo-400x400.png: PNG contains banned legacy hex #8CC8FF" in e for e in errs), errs)

    def test_zero_cls_profile_and_root_readme_gate(self) -> None:
        # Missing width/height, non-integer dims, aspect-ratio drift, and unsized shields badge fail deterministically.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            p = root / "profile" / "README.md"
            p.write_text(
                p.read_text(encoding="utf-8")
                .replace('width="289" height="72"', 'height="72"', 1)
                .replace('width="820" height="461"', 'width="820" height="200"', 1)
                .replace('alt="automatest.org" height="20"', 'alt="automatest.org"', 1),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("Zero-CLS <img> missing explicit positive integer width/height" in e for e in errs), errs)
            self.assertTrue(any("Zero-CLS aspect-ratio drift" in e for e in errs), errs)
            self.assertTrue(any("Zero-CLS shields badge must declare height='20'" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            rd = root / "README.md"
            rd.write_text(
                rd.read_text(encoding="utf-8").replace('width="289" height="72"', 'width="100%" height="72"', 1),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("README.md: Zero-CLS lockup <img> missing explicit positive integer width/height" in e for e in errs), errs)

    def test_brain_pinned_png_parity_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            root = _copy_repo(td)
            brain = td / "brain"
            out_dir = brain / "brand" / "automatest" / "identity" / "out"
            sig_dir = brain / "brand" / "automatest" / "identity" / "signature"
            out_dir.mkdir(parents=True)
            sig_dir.mkdir(parents=True)
            manifest_assets: list[dict[str, object]] = []
            for hosted_name, (subdirs, brain_name) in cba.CROSS_REPO_BRAIN_ASSETS.items():
                raw = (root / "profile" / "assets" / hosted_name).read_bytes()
                w, h = cba.EXPECTED_PNG_DIMS[hosted_name]
                for sub in subdirs:
                    (brain / "brand" / "automatest" / "identity" / sub / brain_name).write_bytes(raw)
                manifest_assets.append({
                    "file": brain_name,
                    "width": w,
                    "height": h,
                    "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                })
            (out_dir / "manifest.json").write_text(json.dumps({"assets": manifest_assets}), encoding="utf-8")
            self.assertEqual(cba.check_brain_sig_banners(root, brain), [])

            # Tamper sig-mark-128.png in brain -> deterministic drift error.
            (out_dir / "sig-mark-128.png").write_bytes(b"drifted")
            errs = cba.check_brain_sig_banners(root, brain)
            self.assertTrue(any("sig-mark-128.png: SHA-256 drift vs brain identity/out/sig-mark-128.png" in e for e in errs), errs)

    def test_adversarial_extra_assets_json_hardening_png_alpha_and_zero_cls_bypasses(self) -> None:
        # 1. Extra PNG with banned hex and nested SVG with <script> are audited even when pinned in manifest.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            (root / "profile" / "assets" / "extra.png").write_bytes(_make_rgb_png(4, 4, (0xE1, 0x1D, 0x48)))
            sub_dir = root / "profile" / "assets" / "sub"
            sub_dir.mkdir()
            (sub_dir / "evil.svg").write_text(
                '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" data-geometry="caliber-v1"><script>alert(1)</script></svg>',
                encoding="utf-8",
            )
            _sync_asset_manifest(root)
            errs = cba.check_repo(root)
            self.assertTrue(any("extra.png: PNG contains banned legacy hex #E11D48" in e for e in errs), errs)
            self.assertTrue(any("sub/evil.svg: forbidden SVG tag <script>" in e for e in errs), errs)

        # 2. Disallowed extension (.exe) fails build_asset_manifest and check_repo.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            (root / "profile" / "assets" / "bad.exe").write_bytes(b"MZ")
            with self.assertRaises(ValueError):
                cba.build_asset_manifest(root)
            errs = cba.check_repo(root)
            self.assertTrue(any("disallowed hosted asset file type 'exe'" in e for e in errs), errs)

        # 3. Manifest rejects NaN, duplicate keys, extra keys, and non-image width/height.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            mpath = root / "profile" / "assets" / cba.ASSET_MANIFEST_FILE
            raw_m = mpath.read_text(encoding="utf-8")
            mpath.write_text(raw_m.replace('"width": 962.2', '"width": NaN', 1), encoding="utf-8")
            errs_nan = cba.check_repo(root)
            self.assertTrue(any("forbidden non-standard JSON constant" in e for e in errs_nan), errs_nan)

            mpath.write_text('{"schema":"a","schema":"b"}', encoding="utf-8")
            errs_dup = cba.check_repo(root)
            self.assertTrue(any("duplicate JSON key 'schema'" in e for e in errs_dup), errs_dup)

            data = json.loads(raw_m)
            data["extraTop"] = 1
            for item in data["assets"]:
                if item["type"] == "css":
                    item["width"] = 10
                    break
            mpath.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            errs_keys = cba.check_repo(root)
            self.assertTrue(any("unsupported top-level keys ['extraTop']" in e for e in errs_keys), errs_keys)
            self.assertTrue(any("has unsupported keys ['width']" in e for e in errs_keys), errs_keys)

        # 4. PNG pixel scanner handles translucent alpha>0, RGB tRNS transparency key, and truncated input.
        def _chunk(ctype: bytes, payload: bytes) -> bytes:
            return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", zlib.crc32(ctype + payload) & 0xFFFFFFFF)

        rgba_semi = (
            cba.PNG_SIG
            + _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
            + _chunk(b"IDAT", zlib.compress(b"\x00\xe1\x1d\x48\x7f"))
            + _chunk(b"IEND", b"")
        )
        self.assertEqual(cba._check_png_banned_hexes(rgba_semi), ["#E11D48"])

        rgb_trns = (
            cba.PNG_SIG
            + _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + _chunk(b"tRNS", struct.pack(">HHH", 0xE1, 0x1D, 0x48))
            + _chunk(b"IDAT", zlib.compress(b"\x00\xe1\x1d\x48"))
            + _chunk(b"IEND", b"")
        )
        self.assertEqual(cba._check_png_banned_hexes(rgb_trns), [])
        with self.assertRaises(ValueError):
            cba._check_png_banned_hexes(cba.PNG_SIG + b"\x00")

        # 5. Zero-CLS rejects Markdown image in profile/README.md, case/path-normalized aspect drift, bare lockup without dims, and for-the-badge shields.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            p = root / "profile" / "README.md"
            p.write_text(
                p.read_text(encoding="utf-8")
                .replace("style=flat-square&labelColor=0F172A", "style=for-the-badge&labelColor=0F172A", 1)
                + "\n![nosize](https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/hero-light.gif)\n"
                + '<img src="https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/./HERO-LIGHT.GIF" width="820" height="200">\n',
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("forbids Markdown image embed" in e for e in errs), errs)
            self.assertTrue(any("not for-the-badge" in e for e in errs), errs)
            self.assertTrue(any("Zero-CLS aspect-ratio drift" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            rd = root / "README.md"
            rd.write_text(
                rd.read_text(encoding="utf-8") + '\n<img src="profile/assets/lockup-light.svg" alt="bare">\n',
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("README.md: Zero-CLS lockup <img> missing explicit positive integer width/height" in e for e in errs), errs)

    def test_dual_theme_readme_hardening_and_profile_balance(self) -> None:
        base_root = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        base_profile = (REPO_ROOT / "profile" / "README.md").read_text(encoding="utf-8")

        # 1. Root README rejects uppercase fragments, inverted theme asset polarity, trailing non-query suffixes,
        # paired unwrapped imgs, paired image-less anchors, unquoted spaced attrs with ws gap, and Markdown #gh-*-mode-only.
        root_cases = (
            (
                "uppercase_fragments",
                base_root.replace("#gh-light-mode-only", "#GH-LIGHT-MODE-ONLY"),
                "README.md: non-lowercase #gh-*-mode-only fragment",
            ),
            (
                "inverted_polarity",
                base_root.replace("automatest-lockup-light.svg", "TMP_LOCKUP")
                .replace("automatest-lockup-dark.svg", "automatest-lockup-light.svg")
                .replace("TMP_LOCKUP", "automatest-lockup-dark.svg"),
                "README.md: inverted theme asset 'profile/assets/automatest-lockup-dark.svg#gh-light-mode-only' paired with #gh-light-mode-only",
            ),
            (
                "trailing_hash_suffix",
                base_root.replace("automatest.org/#gh-light-mode-only", "automatest.org/#gh-light-mode-only#extra"),
                "README.md: trailing suffix after #gh-*-mode-only fragment",
            ),
            (
                "paired_unwrapped_imgs",
                base_root
                + '\n<img src="profile/assets/automatest-lockup-light.svg#gh-light-mode-only" width="289" height="72" alt="l">'
                + '<img src="profile/assets/automatest-lockup-dark.svg#gh-dark-mode-only" width="289" height="72" alt="d">\n',
                "README.md: #gh-light-mode-only image must be wrapped in a matching anchor",
            ),
            (
                "paired_imageless_anchors",
                base_root
                + '\n<a href="https://www.automatest.org/#gh-light-mode-only">l</a>'
                + '<a href="https://www.automatest.org/#gh-dark-mode-only">d</a>\n',
                "README.md: #gh-light-mode-only anchor missing nested <img>",
            ),
            (
                "unquoted_spaced_attr_ws_gap",
                base_root.replace(
                    '</a><a href="https://www.automatest.org/#gh-dark-mode-only">',
                    '</a> <a href = https://www.automatest.org/#gh-dark-mode-only>',
                ),
                "README.md: whitespace forbidden between paired #gh-light-mode-only/#gh-dark-mode-only anchors",
            ),
            (
                "markdown_theme_img",
                base_root + "\n![Automatest](profile/assets/automatest-lockup-light.svg#gh-light-mode-only)\n",
                "README.md: Markdown image embed 'profile/assets/automatest-lockup-light.svg#gh-light-mode-only' cannot use #gh-*-mode-only",
            ),
            (
                "newline_after_fragment",
                base_root
                + '\n<a href="https://www.automatest.org/#gh-light-mode-only&#10;extra">'
                + '<img src="profile/assets/automatest-lockup-light.svg#gh-light-mode-only&#10;extra" width="289" height="72" alt="x"></a>\n',
                "README.md: trailing suffix after #gh-*-mode-only fragment",
            ),
            (
                "trailing_space_after_fragment",
                base_root.replace(
                    'automatest.org/#gh-light-mode-only"',
                    'automatest.org/#gh-light-mode-only "',
                ),
                "README.md: trailing suffix after #gh-*-mode-only fragment",
            ),
            (
                "duplicate_mixed_fragments",
                base_root.replace(
                    "automatest.org/#gh-light-mode-only",
                    "automatest.org/#gh-dark-mode-only#gh-light-mode-only",
                ),
                "README.md: trailing suffix after #gh-*-mode-only fragment",
            ),
            (
                "nested_unclosed_anchor",
                base_root.replace(
                    '</a><a href="https://www.automatest.org/#gh-dark-mode-only">',
                    '<a href="https://www.automatest.org/#gh-dark-mode-only">',
                ),
                "README.md: nested or unclosed #gh-*-mode-only <a> tag is forbidden",
            ),
            (
                "comment_open_inside_code_fence_hiding_picture",
                base_root
                + '\n```html\n<!--\n```\n<picture><source srcset="x"></picture>\n<!-- -->\n',
                "README.md: forbidden <picture>/<source> tag",
            ),
            (
                "fence_open_inside_html_comment_hiding_picture",
                base_root
                + '\n<!--\n```html\n-->\n<picture><source srcset="x"></picture>\n',
                "README.md: forbidden <picture>/<source> tag",
            ),
            (
                "inline_code_comment_open_hiding_picture",
                base_root
                + '\nUse `<!--` carefully.\n<picture><source srcset="x"></picture>\n<!-- -->\n',
                "README.md: forbidden <picture>/<source> tag",
            ),
        )
        for label, content, needle in root_cases:
            with self.subTest(root_case=label), tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo(Path(tmp))
                (root / "README.md").write_text(content, encoding="utf-8")
                errs = cba.check_repo(root)
                self.assertTrue(any(needle in e for e in errs), (label, errs))

        # 2. Ordinary non-theme <a>, inline code spans, and blank-line-separated dual-theme pairs must NOT false-positive.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            pair_line = (
                '<a href="https://www.automatest.org/#gh-light-mode-only">'
                '<img src="profile/assets/automatest-lockup-light.svg#gh-light-mode-only" alt="Automatest" width="289" height="72"></a>'
                '<a href="https://www.automatest.org/#gh-dark-mode-only">'
                '<img src="profile/assets/automatest-lockup-dark.svg#gh-dark-mode-only" alt="Automatest" width="289" height="72"></a>'
            )
            (root / "README.md").write_text(
                '<a href="https://www.automatest.org/">Home</a>\n'
                + base_root
                + "\nDo not use `<picture>`, `<source>`, or `#gh-light-mode-only?v=1` in READMEs.\n\n"
                + pair_line
                + "\n\n"
                + pair_line
                + "\n",
                encoding="utf-8",
            )
            self.assertEqual(cba.check_repo(root), [])

        # 3. profile/README.md rejects unbalanced #gh-*-mode-only anchors/imgs, uppercase fragments, and inverted polarity.
        profile_cases = (
            (
                "profile_unbalanced_anchor",
                base_profile + '\n<a href="https://www.automatest.org/#gh-light-mode-only">extra</a>\n',
                "profile/README.md: unbalanced #gh-light-mode-only",
            ),
            (
                "profile_unbalanced_img",
                base_profile
                + '\n<img src="https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/automatest-lockup-light.svg#gh-light-mode-only" width="160" height="40" alt="extra">\n',
                "profile/README.md: unbalanced #gh-light-mode-only",
            ),
            (
                "profile_uppercase_frag",
                base_profile.replace("hero-dark.gif#gh-dark-mode-only", "hero-dark.gif#GH-DARK-MODE-ONLY"),
                "profile/README.md: non-lowercase #gh-*-mode-only fragment",
            ),
            (
                "profile_inverted_hero_polarity",
                base_profile.replace("hero-light.gif#gh-light-mode-only", "hero-dark.gif#gh-light-mode-only"),
                "profile/README.md: inverted theme asset",
            ),
        )
        for label, content, needle in profile_cases:
            with self.subTest(profile_case=label), tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo(Path(tmp))
                (root / "profile" / "README.md").write_text(content, encoding="utf-8")
                errs = cba.check_repo(root)
                self.assertTrue(any(needle in e for e in errs), (label, errs))

    def test_cli_e2e_dual_theme_readme_exit_codes(self) -> None:
        script = SCRIPT_DIR / "check_brand_assets.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            ok = subprocess.run(
                [sys.executable, str(script), "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("BRAND_ASSETS_PASS", ok.stdout)

            # Mutate root README.md with legacy <picture>/<source> -> CLI exits non-zero.
            root_readme = root / "README.md"
            orig_root = root_readme.read_text(encoding="utf-8")
            root_readme.write_text(orig_root + '\n<picture><source srcset="x"></picture>\n', encoding="utf-8")
            bad_pic = subprocess.run(
                [sys.executable, str(script), "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_pic.returncode, 1, bad_pic.stdout)
            self.assertIn("README.md: forbidden <picture>/<source> tag", bad_pic.stderr)

            # Mutate root README.md with unbalanced #gh-*-mode-only anchors -> CLI exits non-zero.
            root_readme.write_text(
                orig_root + '\n<a href="https://www.automatest.org/#gh-light-mode-only">x</a>\n',
                encoding="utf-8",
            )
            bad_root_unbal = subprocess.run(
                [sys.executable, str(script), "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_root_unbal.returncode, 1, bad_root_unbal.stdout)
            self.assertIn("README.md: unbalanced #gh-light-mode-only", bad_root_unbal.stderr)

            # Restore root README.md and mutate profile/README.md with legacy <picture> and unbalanced #gh-*-mode-only.
            root_readme.write_text(orig_root, encoding="utf-8")
            prof_readme = root / "profile" / "README.md"
            orig_prof = prof_readme.read_text(encoding="utf-8")
            prof_readme.write_text(orig_prof + '\n<picture><source srcset="x"></picture>\n', encoding="utf-8")
            bad_prof_pic = subprocess.run(
                [sys.executable, str(script), "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_prof_pic.returncode, 1, bad_prof_pic.stdout)
            self.assertIn("profile/README.md: forbidden <picture>/<source> tag", bad_prof_pic.stderr)

            prof_readme.write_text(
                orig_prof + '\n<a href="https://www.automatest.org/#gh-dark-mode-only">x</a>\n',
                encoding="utf-8",
            )
            bad_prof_unbal = subprocess.run(
                [sys.executable, str(script), "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_prof_unbal.returncode, 1, bad_prof_unbal.stdout)
            self.assertIn("profile/README.md: unbalanced #gh-light-mode-only", bad_prof_unbal.stderr)

    def test_pinned_central_hero_sha_urls_accepted_and_bypass_variants_rejected(self) -> None:
        valid_sha = "81038a2463cdfbf7af0df011f43d6778f7169019"
        alt_sha = "a" * 40
        base_profile = (REPO_ROOT / "profile" / "README.md").read_text(encoding="utf-8")

        # 1. Valid alternate lowercase 40-hex SHA and github.com /raw/<40-hex>/ central hero URLs pass.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            (root / "profile" / "README.md").write_text(
                base_profile.replace(valid_sha, alt_sha),
                encoding="utf-8",
            )
            self.assertEqual(cba.check_repo(root), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            rd = root / "README.md"
            rd.write_text(
                rd.read_text(encoding="utf-8")
                + f'\n<img src="https://github.com/AutomatestHQ/.github/raw/{valid_sha}/profile/assets/heroes/automatest-hq-dot-github/hero-light.gif" width="820" height="461" alt="ok">\n',
                encoding="utf-8",
            )
            self.assertEqual(cba.check_repo(root), [])

        # 2. Floating main hero URL in profile/README.md is rejected.
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_repo(Path(tmp))
            (root / "profile" / "README.md").write_text(
                base_profile.replace(
                    f"{valid_sha}/profile/assets/heroes/automatest-hq-dot-github/hero-light.gif",
                    "main/profile/assets/hero-light.gif",
                ),
                encoding="utf-8",
            )
            errs = cba.check_repo(root)
            self.assertTrue(any("missing hero GIF reference 'hero-light.gif'" in e for e in errs), errs)

        # 3. Non-central paths, bad SHAs, non-GIFs, traversal, and http:// downgrade are rejected.
        bad_cases = (
            (
                f"https://raw.githubusercontent.com/AutomatestHQ/.github/{valid_sha}/profile/assets/hero-light.png",
                f"non-main ref '{valid_sha}' for hero-light.png",
            ),
            (
                f"https://raw.githubusercontent.com/AutomatestHQ/.github/{valid_sha}/profile/assets/heroes/shaft/hero-light.gif",
                f"non-main ref '{valid_sha}' for heroes/shaft/hero-light.gif",
            ),
            (
                f"https://raw.githubusercontent.com/AutomatestHQ/.github/{valid_sha.upper()}/profile/assets/heroes/automatest-hq-dot-github/hero-light.gif",
                f"non-main ref '{valid_sha.upper()}'",
            ),
            (
                "https://raw.githubusercontent.com/AutomatestHQ/.github/81038a2463cd/profile/assets/heroes/automatest-hq-dot-github/hero-light.gif",
                "non-main ref '81038a2463cd'",
            ),
            (
                f"https://raw.githubusercontent.com/AutomatestHQ/.github/{'z' * 40}/profile/assets/heroes/automatest-hq-dot-github/hero-light.gif",
                f"non-main ref '{'z' * 40}'",
            ),
            (
                f"https://raw.githubusercontent.com/AutomatestHQ/.github/{valid_sha}/profile/assets/heroes/automatest-hq-dot-github/hero-light.png",
                f"non-main ref '{valid_sha}' for heroes/automatest-hq-dot-github/hero-light.png",
            ),
            (
                f"https://raw.githubusercontent.com/AutomatestHQ/.github/{valid_sha}/profile/assets/heroes/automatest-hq-dot-github/../hero-light.gif",
                f"non-main ref '{valid_sha}'",
            ),
            (
                f"http://raw.githubusercontent.com/AutomatestHQ/.github/{valid_sha}/profile/assets/heroes/automatest-hq-dot-github/hero-light.gif",
                "raw asset URL must use https:// for heroes/automatest-hq-dot-github/hero-light.gif",
            ),
            (
                f"https://github.com/AutomatestHQ/.github/raw/{valid_sha}/profile/assets/hero-light.png",
                f"non-main ref '{valid_sha}' for hero-light.png",
            ),
        )
        for bad_url, needle in bad_cases:
            with self.subTest(bad_url=bad_url), tempfile.TemporaryDirectory() as tmp:
                root = _copy_repo(Path(tmp))
                rd = root / "README.md"
                rd.write_text(rd.read_text(encoding="utf-8") + f'\n<img src="{bad_url}" alt="bad">\n', encoding="utf-8")
                errs = cba.check_repo(root)
                self.assertTrue(any(needle in e for e in errs), (bad_url, errs))


if __name__ == "__main__":
    unittest.main()
