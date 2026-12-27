"""Unit tests for check_brand_assets.py (#16 hardening)."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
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


if __name__ == "__main__":
    unittest.main()
