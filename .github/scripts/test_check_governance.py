#!/usr/bin/env python3
"""Unit and adversarial negative-path tests for .github/scripts/check_governance.py."""
from __future__ import annotations

import contextlib
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "check_governance.py"
REPO_ROOT = SCRIPT_PATH.parents[2]

spec = importlib.util.spec_from_file_location("check_governance", SCRIPT_PATH)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class GovernanceCheckTest(unittest.TestCase):
    @contextlib.contextmanager
    def _temp_repo(self):
        td = Path(tempfile.mkdtemp(prefix="gov-test-"))
        try:
            root = td / "repo"
            root.mkdir()
            for rel in (
                "SECURITY.md",
                "CODE_OF_CONDUCT.md",
                "SUPPORT.md",
                ".github/PULL_REQUEST_TEMPLATE.md",
                ".github/ISSUE_TEMPLATE/config.yml",
                ".github/ISSUE_TEMPLATE/bug_report.yml",
                ".github/ISSUE_TEMPLATE/feature_request.yml",
                ".github/rulesets/main-brand-assets.json",
                ".github/workflows/brand-assets.yml",
            ):
                src = REPO_ROOT / rel
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
            yield root
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_live_repo_passes(self) -> None:
        self.assertEqual(mod.check_repo(REPO_ROOT), [])

    def test_allows_name_or_with_before_uses_and_ignores_block_scalar_uses(self) -> None:
        wf = """name: Test
on: [push]
permissions:
  contents: read
jobs:
    verify-brand-assets:
        runs-on: ubuntu-latest
        timeout-minutes: 5
        steps:
            - name: Checkout repo
              with:
                  persist-credentials: false
              uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1, node24
            - name: Print example
              run: |
                  echo "uses: actions/checkout@v4"
                  echo "escaped \\"# not a comment\\""
"""
        contexts, errs = mod._parse_workflow(wf, "test.yml")
        self.assertEqual(errs, [])
        self.assertEqual(contexts, {"verify-brand-assets"})

    def test_rejects_flow_style_unpinned_action_and_missing_persist_credentials(self) -> None:
        wf = """name: FlowBypass
on: [push]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps: [{ uses: "actions/checkout@v4" }]
"""
        _, errs = mod._parse_workflow(wf, "flow.yml")
        self.assertTrue(any("unpinned action" in e for e in errs), errs)

        wf_pin = wf.replace(
            'actions/checkout@v4',
            'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
        )
        _, errs2 = mod._parse_workflow(wf_pin, "flow2.yml")
        self.assertTrue(any("persist-credentials: false" in e for e in errs2), errs2)

    def test_rejects_unapproved_core_sha_and_node20_comment(self) -> None:
        with self._temp_repo() as root:
            wf = root / ".github/workflows/brand-assets.yml"
            wf.write_text(
                wf.read_text(encoding="utf-8").replace(
                    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1, node24",
                    "actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # Node.js 20",
                ),
                encoding="utf-8",
            )
            errs = mod.check_repo(root)
            self.assertTrue(any("unapproved or non-Node24" in e for e in errs), errs)
            self.assertTrue(any("deprecated Node runtime" in e for e in errs), errs)

    def test_job_display_name_replaces_job_id_in_contexts(self) -> None:
        wf = """name: Named
on: [push]
permissions:
  contents: read
jobs:
  internal-id:
    name: Public Check Name
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo ok
"""
        contexts, errs = mod._parse_workflow(wf, "named.yml")
        self.assertEqual(errs, [])
        self.assertEqual(contexts, {"Public Check Name"})

    def test_rejects_write_all_empty_permissions_and_missing_timeout(self) -> None:
        wf = """name: BadPerm
on: [push]
permissions: write-all
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        _, errs = mod._parse_workflow(wf, "bad.yml")
        self.assertTrue(any("write-all" in e for e in errs), errs)
        self.assertTrue(any("timeout-minutes" in e for e in errs), errs)

        wf_empty = wf.replace("permissions: write-all", "permissions:")
        _, errs2 = mod._parse_workflow(wf_empty, "empty.yml")
        self.assertTrue(any("least-privilege scopes" in e for e in errs2), errs2)

    def test_split_yaml_comment_handles_escaped_quotes(self) -> None:
        code, comment = mod._split_yaml_comment('  val: "foo \\"# not comment\\"" # real comment')
        self.assertEqual(code, '  val: "foo \\"# not comment\\""')
        self.assertEqual(comment, "# real comment")
        code2, comment2 = mod._split_yaml_comment("  val: 'it''s # inside' # real")
        self.assertEqual(code2, "  val: 'it''s # inside'")
        self.assertEqual(comment2, "# real")

    def test_rejects_ruleset_schema_errors_and_context_drift(self) -> None:
        with self._temp_repo() as root:
            rs = root / ".github/rulesets/main-brand-assets.json"
            data = json.loads(rs.read_text(encoding="utf-8"))
            data["target"] = "invalid"
            data["enforcement"] = "maybe"
            data["rules"][0]["parameters"]["required_status_checks"][0]["context"] = "nonexistent-job"
            data["rules"][0]["parameters"]["required_status_checks"][0]["integration_id"] = True
            rs.write_text(json.dumps(data), encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("'target'" in e for e in errs), errs)
            self.assertTrue(any("'enforcement'" in e for e in errs), errs)
            self.assertTrue(any("not found in workflow jobs" in e for e in errs), errs)
            self.assertTrue(any("integration_id" in e for e in errs), errs)

            rs.write_text("{invalid json", encoding="utf-8")
            errs_bad = mod.check_repo(root)
            self.assertTrue(any("invalid JSON" in e for e in errs_bad), errs_bad)

    def test_rejects_missing_community_health_and_private_leaks_and_symlinks(self) -> None:
        with self._temp_repo() as root:
            (root / "SECURITY.md").unlink()
            (root / "CODE_OF_CONDUCT.md").write_text("# CoC\nShort placeholder without required sections anywhere.\n", encoding="utf-8")
            (root / ".github/PULL_REQUEST_TEMPLATE.md").write_text(
                "## Summary\nMinimal template without checklist text or required sections.\n",
                encoding="utf-8",
            )
            (root / "SUPPORT.md").write_text(
                "# Support\nSee /Users/alice/secrets and docs.automatest.org and SECURITY.md for info.\n",
                encoding="utf-8",
            )
            errs = mod.check_repo(root)
            self.assertTrue(any("SECURITY.md" in e for e in errs), errs)
            self.assertTrue(any("CODE_OF_CONDUCT.md" in e for e in errs), errs)
            self.assertTrue(any("anti-contract-theater" in e for e in errs), errs)
            self.assertTrue(any("local home path" in e for e in errs), errs)

            outside = root.parent / "outside.md"
            outside.write_text("# Outside\n" + "x" * 60, encoding="utf-8")
            (root / "SUPPORT.md").unlink()
            (root / "SUPPORT.md").symlink_to(outside)
            errs_sym = mod.check_repo(root)
            self.assertTrue(any("symlink" in e for e in errs_sym), errs_sym)


if __name__ == "__main__":
    unittest.main()
