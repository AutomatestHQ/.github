#!/usr/bin/env python3
"""Unit and adversarial negative-path tests for .github/scripts/check_catalog_parity.py."""
from __future__ import annotations

import contextlib
import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "check_catalog_parity.py"
REPO_ROOT = SCRIPT_PATH.parents[2]

spec = importlib.util.spec_from_file_location("check_catalog_parity", SCRIPT_PATH)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


class CatalogParityTests(unittest.TestCase):
    @contextlib.contextmanager
    def _temp_repo(self):
        td = Path(tempfile.mkdtemp(prefix="cat-test-"))
        try:
            root = td / "repo"
            root.mkdir()
            for rel in (
                "README.md",
                "profile/README.md",
                "profile/catalog.json",
                "profile/assets/asset-manifest.json",
                ".github/rulesets/main-brand-assets.json",
            ):
                src = REPO_ROOT / rel
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
            # Copy asset files referenced in catalog so disk containment checks pass.
            catalog = json.loads((root / "profile/catalog.json").read_text(encoding="utf-8"))
            for prod in catalog["products"]:
                for key in ("lockupLight", "lockupDark", "heroLight", "heroDark"):
                    rel_a = prod.get(key)
                    if rel_a:
                        src_a = REPO_ROOT / "profile/assets" / rel_a
                        dst_a = root / "profile/assets" / rel_a
                        dst_a.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src_a, dst_a)
            yield root
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_real_repo_passes_100_percent(self) -> None:
        self.assertEqual(mod.check_repo(REPO_ROOT), [])

    def test_privacy_firewall_rejects_hrsd_and_private_repos_in_catalog_and_readme(self) -> None:
        with self._temp_repo() as root:
            readme = root / "profile/README.md"
            readme.write_text(
                readme.read_text(encoding="utf-8") + "\nSee https://github.com/AutomatestHQ/hrsd-automation-tests\n",
                encoding="utf-8",
            )
            errs = mod.check_repo(root)
            self.assertTrue(any("client hrsd-* repository/identifier" in e for e in errs), errs)
            self.assertTrue(any("not declared as a publicRepo" in e for e in errs), errs)

        with self._temp_repo() as root:
            cat_path = root / "profile/catalog.json"
            cat = json.loads(cat_path.read_text(encoding="utf-8"))
            cat["products"].append({
                "id": "hrsd-client",
                "displayName": "Client Demo",
                "category": "curriculum-reference",
                "colorPartition": "automatest",
                "publicRepo": True,
                "repo": "AutomatestHQ/hrsd-automation-tests",
                "repoUrl": "https://github.com/AutomatestHQ/hrsd-automation-tests",
                "docsUrl": "https://github.com/AutomatestHQ/hrsd-automation-tests",
                "extraUrls": [],
                "lockupLight": None,
                "lockupDark": None,
                "heroLight": None,
                "heroDark": None,
                "showInOrgProfile": False,
                "showInShaftRedirect": False,
            })
            cat_path.write_text(json.dumps(cat, indent=2), encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("client hrsd-* repository/identifier" in e for e in errs), errs)

        # Verify private brain / chaos-hub repo URLs are blocked.
        for injected, expected in (
            ("https://github.com/AutomatestHQ/automatest-brain", "private automatest-brain"),
            ("https://github.com/AutomatestHQ/omg-brain", "private omg-brain"),
            ("https://github.com/AutomatestHQ/chaos-hub", "private chaos-hub"),
            ("https://github.com/AutomatestHQ/automatest-selenium-webdriver-course", "private course"),
            ("Legacy AUTOMA-TEST branding", "AUTOMA-TEST"),
            ("Uses ChaosEngine joined name", "non-canonical joined product name"),
        ):
            with self.subTest(injected=injected):
                errs = mod.scan_privacy_firewall(injected, "sample.md")
                self.assertTrue(any(expected in e for e in errs), (expected, errs))

    def test_rejects_banned_legacy_hex_and_readme_drift(self) -> None:
        with self._temp_repo() as root:
            cat_path = root / "profile/catalog.json"
            cat = json.loads(cat_path.read_text(encoding="utf-8"))
            cat["caliberV21"]["colorPartitions"]["shaft"]["accent"] = "#0EA5E9"
            cat_path.write_text(json.dumps(cat, indent=2), encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("banned" in e and "#0EA5E9" in e for e in errs), errs)

        with self._temp_repo() as root:
            readme = root / "profile/README.md"
            readme.write_text(
                readme.read_text(encoding="utf-8").replace("https://github.com/AutomatestHQ/chaos-vr", "https://example.invalid/removed"),
                encoding="utf-8",
            )
            errs = mod.check_repo(root)
            self.assertTrue(any("missing catalog repoUrl 'https://github.com/AutomatestHQ/chaos-vr'" in e for e in errs), errs)

    def test_rejects_ruleset_and_asset_manifest_drift(self) -> None:
        with self._temp_repo() as root:
            rs_path = root / ".github/rulesets/main-brand-assets.json"
            rs = json.loads(rs_path.read_text(encoding="utf-8"))
            rs["rules"] = [r for r in rs["rules"] if r.get("type") != "required_signatures"]
            for r in rs["rules"]:
                if r.get("type") == "pull_request":
                    r["parameters"]["allowed_merge_methods"] = ["squash"]
            rs_path.write_text(json.dumps(rs, indent=2), encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("missing required_signatures" in e for e in errs), errs)
            self.assertTrue(any("allowed_merge_methods" in e for e in errs), errs)

        with self._temp_repo() as root:
            cat_path = root / "profile/catalog.json"
            cat = json.loads(cat_path.read_text(encoding="utf-8"))
            cat["products"][0]["lockupDark"] = None
            cat_path.write_text(json.dumps(cat, indent=2), encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("lockupLight and lockupDark must be paired" in e for e in errs), errs)

    def test_r1_adversarial_bypasses_unicode_escape_excluded_patterns_traversal_and_partition(self) -> None:
        # 1. Smuggling leaked strings inside excludedRepoPatterns or extra org key rejected.
        with self._temp_repo() as root:
            cat_path = root / "profile/catalog.json"
            cat = json.loads(cat_path.read_text(encoding="utf-8"))
            cat["governanceParity"]["privacyFirewall"]["excludedRepoPatterns"].append("/home/alice/secrets")
            cat["organization"]["excludedRepoPatterns"] = ["hrsd-acme-prod"]
            cat_path.write_text(json.dumps(cat, indent=2), encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("unallowlisted entries" in e for e in errs), errs)
            self.assertTrue(any("unknown keys ['excludedRepoPatterns']" in e for e in errs), errs)
            self.assertTrue(any("client hrsd-* repository/identifier" in e for e in errs), errs)

        # 2. JSON \uXXXX Unicode escape smuggling caught via recursive decoded scan.
        with self._temp_repo() as root:
            cat_path = root / "profile/catalog.json"
            raw = cat_path.read_text(encoding="utf-8")
            raw = raw.replace('"AutomatestHQ/shaft"', '"AutomatestHQ/\\u0068rsd-client"')
            raw = raw.replace('"#005596"', '"#0e\\u00615e9"', 1)
            cat_path.write_text(raw, encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("client hrsd-* repository/identifier" in e for e in errs), errs)
            self.assertTrue(any("banned legacy hex #0EA5E9" in e for e in errs), errs)

        # 3. Broadened privacy firewall & README org repo URL variants.
        for sample, expected in (
            ("?repo=hrsd-client", "client hrsd-*"),
            ("<strong>my-hrsd-app</strong>", "client hrsd-*"),
            ("https://github.com:443/AutomatestHQ//chaos%2dhub", "private chaos-hub"),
        ):
            with self.subTest(sample=sample):
                errs = mod.scan_privacy_firewall(sample, "test.md")
                self.assertTrue(any(expected in e for e in errs), (expected, errs))

        with self._temp_repo() as root:
            readme = root / "profile/README.md"
            readme.write_text(
                readme.read_text(encoding="utf-8") + "\nhttps://www.github.com:443/AutomatestHQ/undocumented-repo\n",
                encoding="utf-8",
            )
            errs = mod.check_repo(root)
            self.assertTrue(any("not declared as a publicRepo" in e for e in errs), errs)

        # 4. Asset path traversal and self-contradicting colorPartitions.forbidden rejected.
        with self._temp_repo() as root:
            cat_path = root / "profile/catalog.json"
            cat = json.loads(cat_path.read_text(encoding="utf-8"))
            cat["products"][0]["lockupLight"] = "../../README.md"
            cat["caliberV21"]["colorPartitions"]["shaft"]["forbidden"].append("#005596")
            cat_path.write_text(json.dumps(cat, indent=2), encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("path traversal" in e for e in errs), errs)
            self.assertTrue(any("contradicts forbidden list" in e for e in errs), errs)

    def test_r2_hardening_html_entities_duplicate_json_keys_and_empty_manifest(self) -> None:
        # 1. HTML entity smuggling in profile/README.md caught by both privacy firewall and undocumented-repo check.
        with self._temp_repo() as root:
            readme = root / "profile/README.md"
            readme.write_text(
                readme.read_text(encoding="utf-8")
                + '\n<a href="https://github.com/AutomatestHQ/&#104;rsd-client">Demo</a>\n',
                encoding="utf-8",
            )
            errs = mod.check_repo(root)
            self.assertTrue(any("client hrsd-* repository/identifier" in e for e in errs), errs)
            self.assertTrue(any("not declared as a publicRepo" in e for e in errs), errs)

        # 2. Duplicate JSON keys in catalog.json rejected (prevents privacy-firewall / hex smuggling).
        with self._temp_repo() as root:
            cat_path = root / "profile/catalog.json"
            raw = cat_path.read_text(encoding="utf-8").replace(
                '"repo": "AutomatestHQ/shaft",',
                '"repo": "AutomatestHQ/hrsd-client",\n      "repo": "AutomatestHQ/shaft",',
                1,
            )
            cat_path.write_text(raw, encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("duplicate JSON key 'repo'" in e for e in errs), errs)

        # 3. Empty asset-manifest.json fails closed instead of silently skipping asset checks.
        with self._temp_repo() as root:
            (root / "profile/assets/asset-manifest.json").write_text('{"assets": []}', encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("non-empty 'assets' list" in e for e in errs), errs)

    def test_pinned_parent_hero_url_validation(self) -> None:
        valid_sha = "81038a2463cdfbf7af0df011f43d6778f7169019"
        base_readme = (REPO_ROOT / "profile/README.md").read_text(encoding="utf-8")
        for label, content in (
            ("short_sha", base_readme.replace(valid_sha, valid_sha[:12], 2)),
            ("uppercase_sha", base_readme.replace(valid_sha, valid_sha.upper(), 2)),
            ("trailing_query", base_readme.replace("hero-light.gif#gh-light-mode-only", "hero-light.gif#gh-light-mode-only?v=1")),
            ("wrong_repo_dir", base_readme.replace("heroes/automatest-hq-dot-github/hero-light.gif", "heroes/shaft/hero-light.gif")),
        ):
            with self.subTest(case=label), self._temp_repo() as root:
                (root / "profile/README.md").write_text(content, encoding="utf-8")
                errs = mod.check_repo(root)
                self.assertTrue(any("missing parent-brand heroLight 'hero-light.gif'" in e for e in errs), (label, errs))


if __name__ == "__main__":
    unittest.main()
