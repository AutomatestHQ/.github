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
                ".github/ISSUE_TEMPLATE/epic_feature.yml",
                ".github/dependabot.yml",
                ".github/rulesets/main-brand-assets.json",
                ".github/workflows/brand-assets.yml",
                ".github/workflows/security.yml",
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
            sc_rule = next(r for r in data["rules"] if r.get("type") == "required_status_checks")
            sc_rule["parameters"]["required_status_checks"][0]["context"] = "nonexistent-job"
            sc_rule["parameters"]["required_status_checks"][0]["integration_id"] = True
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

    def test_issue_forms_and_config_parse_live_templates(self) -> None:
        bug = mod._parse_yaml_strict(
            (REPO_ROOT / ".github/ISSUE_TEMPLATE/bug_report.yml").read_text(encoding="utf-8"),
            "bug_report.yml",
        )
        epic = mod._parse_yaml_strict(
            (REPO_ROOT / ".github/ISSUE_TEMPLATE/epic_feature.yml").read_text(encoding="utf-8"),
            "epic_feature.yml",
        )
        cfg = mod._parse_yaml_strict(
            (REPO_ROOT / ".github/ISSUE_TEMPLATE/config.yml").read_text(encoding="utf-8"),
            "config.yml",
        )
        self.assertEqual(bug["labels"], ["bug"])
        self.assertEqual(epic["labels"], ["enhancement"])
        self.assertIsInstance(cfg["contact_links"], list)
        self.assertGreaterEqual(len(cfg["contact_links"]), 2)

    def test_issue_form_rejects_malformed_yaml_syntax(self) -> None:
        bad_yamls = {
            "tab_indent": "name: Bug\ndescription: Desc\nbody:\n\t- type: markdown\n",
            "duplicate_key": "name: Bug\nname: Dup\ndescription: Desc\nbody:\n  - type: markdown\n    attributes:\n      value: hi\n",
            "unclosed_quote": 'name: "Unclosed\ndescription: Desc\nbody:\n  - type: markdown\n',
            "unclosed_flow_list": 'name: Bug\ndescription: Desc\nlabels: ["bug"\nbody:\n  - type: markdown\n',
            "bad_dedent_block": "name: Bug\ndescription: Desc\nbody:\n  - type: markdown\n    attributes:\n      value: |\n          line1\n        line2\n",
        }
        for case, raw in bad_yamls.items():
            with self.subTest(case=case):
                errs = mod.validate_issue_form(raw, f"{case}.yml")
                self.assertTrue(errs, f"expected syntax error for {case}")

    def test_issue_form_rejects_github_schema_violations(self) -> None:
        malformed_form = """name: Bad Form
description: Violates GitHub Issue Form schema
unknown_top: true
body:
  - type: markdown
    id: bad_md_id
    attributes:
      value: Hello
    validations:
      required: true
  - type: bogus_widget
    id: bad_type
    attributes:
      label: Nope
  - type: dropdown
    id: product
    attributes:
      label: Product
      default: 99
      options:
        - SHAFT Engine
        - SHAFT Engine
    validations:
      required: "yes"
  - type: textarea
    id: product
    attributes:
      label: Duplicate ID
      unknown_attr: x
  - type: checkboxes
    id: checks
    attributes:
      label: Checks
      options:
        - label: Valid
          required: "nope"
    validations:
      required: true
"""
        errs = mod.validate_issue_form(malformed_form, "bad_form.yml")
        for expected in (
            "unsupported GitHub Issue Form top-level keys",
            "markdown element must not declare 'id'",
            "(markdown) must not declare 'validations'",
            "type invalid ('bogus_widget')",
            "dropdown has duplicate options",
            "dropdown attributes.default out of range",
            "validations.required must be a boolean",
            "duplicate form element id 'product'",
            "attributes has unsupported keys for 'textarea'",
            "(checkboxes) must not declare 'validations'",
            "options[0].required must be a boolean",
        ):
            self.assertTrue(any(expected in e for e in errs), (expected, errs))

    def test_issue_form_rejects_caliber_e2e_and_extra_unvalidated_forms(self) -> None:
        with self._temp_repo() as root:
            bug_path = root / ".github/ISSUE_TEMPLATE/bug_report.yml"
            bug_path.write_text(
                bug_path.read_text(encoding="utf-8")
                .replace("Chaos Engine", "ChaosEngine")
                .replace("id: file_targets", "id: other_field"),
                encoding="utf-8",
            )
            extra = root / ".github/ISSUE_TEMPLATE/extra_broken.yml"
            extra.write_text("name: Extra\ndescription: Broken\nbody: []\n", encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("non-canonical joined Chaos product name 'ChaosEngine'" in e for e in errs), errs)
            self.assertTrue(any("product dropdown missing canonical product name 'Chaos Engine'" in e for e in errs), errs)
            self.assertTrue(any("missing required 'file_targets' field" in e for e in errs), errs)
            self.assertTrue(any("extra_broken.yml: 'body' must be a non-empty list" in e for e in errs), errs)

    def test_issue_config_and_pr_template_reject_drift(self) -> None:
        bad_cfg = """blank_issues_enabled: "yes"
extra_key: 1
contact_links:
  - name: Insecure
    url: http://example.com
    about: Missing https and required links
"""
        cfg_errs = mod.validate_issue_config(bad_cfg, "config.yml")
        for expected in (
            "unsupported config.yml top-level keys",
            "'blank_issues_enabled' must be a boolean",
            "url must use https://",
            "docs.automatest.org",
            "SECURITY.md",
        ):
            self.assertTrue(any(expected in e for e in cfg_errs), (expected, cfg_errs))

        bad_pr = "## Summary\nAnti-contract-theater E2E with no secrets using ChaosControl.\n"
        pr_errs = mod.validate_pr_template(bad_pr, ".github/PULL_REQUEST_TEMPLATE.md")
        for expected in (
            "non-canonical joined Chaos product name 'ChaosControl'",
            "`--merge` compatibility",
            "accidental closing verbs",
            "Caliber v2.1 compliance",
            "canonical Space-Separated Title Case product name 'SHAFT Engine'",
        ):
            self.assertTrue(any(expected in e for e in pr_errs), (expected, pr_errs))

    def test_adversarial_yaml_parser_url_spoof_comment_smuggle_and_md_template(self) -> None:
        # 1. Valid YAML features: leading ---, explicit indent indicator |2, tabs inside block scalar body, wide dash spacing.
        valid_yaml = """---
name: Demo
description: Valid YAML edge cases
body:
  -   type: markdown
      attributes:
        value: |2
          \tindented tab inside block scalar
          second line
"""
        parsed = mod._parse_yaml_strict(valid_yaml, "valid.yml")
        self.assertEqual(parsed["name"], "Demo")
        self.assertIn("\tindented tab", parsed["body"][0]["attributes"]["value"])

        # 2. Invalid YAML bypasses: unquoted ': ', flow mapping, YAML 1.1 boolean trap, unknown escape, nested flow list.
        for label, bad in (
            ("unquoted_colon", "name: Foo: Bar\ndescription: x\nbody: []\n"),
            ("flow_map", "name: Bug\ndescription: x\nlabels: {a: 1}\nbody: []\n"),
            ("yaml11_bool", "name: Bug\ndescription: x\nlabels: [yes]\nbody: []\n"),
            ("bad_escape", 'name: "bad\\z"\ndescription: x\nbody: []\n'),
            ("nested_flow", 'name: Bug\ndescription: x\nlabels: [["bug"]]\nbody: []\n'),
        ):
            with self.subTest(yaml_bypass=label):
                with self.assertRaises(mod._YamlParseError):
                    mod._parse_yaml_strict(bad, f"{label}.yml")

        # 3. Invalid top-level assignees/projects/type types rejected.
        bad_types = """name: Bug
description: Bad optional top types
assignees: 123
projects: true
type: ""
body:
  - type: markdown
    attributes:
      value: hi
"""
        type_errs = mod.validate_issue_form(bad_types, "types.yml")
        self.assertTrue(any("'assignees' must be a string or list" in e for e in type_errs), type_errs)
        self.assertTrue(any("'projects' must be a string or list" in e for e in type_errs), type_errs)
        self.assertTrue(any("'type' must be a non-empty string" in e for e in type_errs), type_errs)

        # 4. Spoofed host URLs in config.yml rejected.
        spoof_cfg = """contact_links:
  - name: Docs
    url: https://evil.example/?ref=docs.automatest.org
    about: Spoofed docs host
  - name: Security
    url: https://evil.example/SECURITY.md
    about: Spoofed security host
"""
        spoof_errs = mod.validate_issue_config(spoof_cfg, "config.yml")
        self.assertTrue(any("docs.automatest.org" in e for e in spoof_errs), spoof_errs)
        self.assertTrue(any("SECURITY.md" in e for e in spoof_errs), spoof_errs)

        # 5. HTML-comment-only PR template clauses rejected; case-insensitive ShaftEngine / Chaosengine caught; legacy .md issue template rejected.
        commented_pr = (
            "<!-- anti-contract-theater E2E no secrets --merge closing verb non-closing Caliber v2.1 "
            "SHAFT Engine Chaos Engine Chaos Control Chaos Terminal Chaos Cut Chaos VR Chaos Hub -->\n"
            "## Summary\nUses ShaftEngine and Chaosengine.\n"
        )
        cpr_errs = mod.validate_pr_template(commented_pr, ".github/PULL_REQUEST_TEMPLATE.md")
        self.assertTrue(any("anti-contract-theater" in e for e in cpr_errs), cpr_errs)
        self.assertTrue(any("ShaftEngine" in e for e in cpr_errs), cpr_errs)
        self.assertTrue(any("Chaosengine" in e for e in cpr_errs), cpr_errs)

        with self._temp_repo() as root:
            (root / ".github/ISSUE_TEMPLATE/legacy_bug.md").write_text("# Old bug template\n", encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("legacy Markdown issue template forbidden" in e for e in errs), errs)

    def test_supply_chain_negative_fixture_workflows_rulesets_and_dependabot(self) -> None:
        # 1. Negative fixture workflow: pull_request_target, unpinned reusable workflow, excessive job permissions, run script injection.
        bad_wf = """name: Negative Fixture
on:
  pull_request_target:
permissions:
  contents: read
jobs:
  reusable:
    uses: AutomatestHQ/shared/.github/workflows/reusable.yml@main
  unsafe:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
      - name: Inject
        run: echo "${{ github.event.pull_request.title }}"
      - name: Multiline Inject
        run: |
          echo "hello"
          echo "${{ github.head_ref }}"
"""
        _, wf_errs = mod._parse_workflow(bad_wf, "negative_fixture.yml")
        for expected in (
            "pull_request_target",
            "unpinned action 'AutomatestHQ/shared/.github/workflows/reusable.yml@main'",
            "excessive job-level write permission 'contents: write'",
            "unpinned action 'actions/checkout@v4'",
            "untrusted GitHub expression interpolation in `run:` command",
            "untrusted GitHub expression interpolation in `run:` block",
        ):
            self.assertTrue(any(expected in e for e in wf_errs), (expected, wf_errs))

        # 2. Ruleset drift: missing required_signatures, non-merge method, conflicting required_linear_history.
        with self._temp_repo() as root:
            rs = root / ".github/rulesets/main-brand-assets.json"
            data = json.loads(rs.read_text(encoding="utf-8"))
            data["rules"] = [r for r in data["rules"] if r.get("type") not in ("required_signatures", "deletion")]
            data["rules"].append({"type": "required_linear_history"})
            for r in data["rules"]:
                if r.get("type") == "pull_request":
                    r["parameters"]["allowed_merge_methods"] = ["merge", "squash"]
            rs.write_text(json.dumps(data, indent=2), encoding="utf-8")
            errs = mod.check_repo(root)
            self.assertTrue(any("must include 'required_signatures'" in e for e in errs), errs)
            self.assertTrue(any("must include 'deletion'" in e for e in errs), errs)
            self.assertTrue(any("must not set 'required_linear_history'" in e for e in errs), errs)
            self.assertTrue(any("allowed_merge_methods must be ['merge']" in e for e in errs), errs)

        # 3. Dependabot drift: missing or non-weekly github-actions rejected.
        with self._temp_repo() as root:
            dep = root / ".github/dependabot.yml"
            dep.write_text(
                "version: 2\nupdates:\n  - package-ecosystem: pip\n    directory: /\n    schedule:\n      interval: monthly\n",
                encoding="utf-8",
            )
            errs = mod.check_repo(root)
            self.assertTrue(any("weekly 'github-actions' updates" in e for e in errs), errs)

            dep.unlink()
            errs_missing = mod.check_repo(root)
            self.assertTrue(any(".github/dependabot.yml: missing required file" in e for e in errs_missing), errs_missing)

    def test_r1_adversarial_workflow_and_ruleset_bypasses(self) -> None:
        # 1. Case-variant core action + unpinned docker:// + quoted keys + zero-indented steps + |2- header + bracket injection.
        wf_tricky = """name: Tricky Bypasses
"on": [
  push,
  pull_request_target
]
"permissions":
  contents: read
jobs:
  sneaky:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    "permissions": write-all
    steps:
    - "uses": Actions/Checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
    - uses: docker://alpine:latest
    - "run": |2-
        echo "${{ github.event['pull_request']['title'] }}"
        echo "${{ github.ref_name }}"
        echo "${{ inputs.cmd }}"
  flow_steps_bleed:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps: [
      { uses: "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1" },
      { uses: "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", with: { persist-credentials: false } },
      { run: "echo ${{ github.event.issue.body }}" }
    ]
  flow_job: { runs-on: ubuntu-latest, permissions: write-all, steps: [{ uses: "actions/checkout@v4" }] }
"""
        _, errs = mod._parse_workflow(wf_tricky, "tricky.yml")
        for expected in (
            "pull_request_target",
            "forbidden job-level `permissions: write-all`",
            "actions/checkout must set `persist-credentials: false`",
            "unpinned docker action 'docker://alpine:latest'",
            "untrusted GitHub expression interpolation in `run:` block",
            "untrusted GitHub expression interpolation in flow `run:` step",
            "flow-style job definition",
            "unpinned action 'actions/checkout@v4'",
        ):
            self.assertTrue(any(expected in e for e in errs), (expected, errs))

        # Verify checkout missing persist-credentials caught in BOTH sneaky and flow_steps_bleed (no cross-step bleed!).
        self.assertGreaterEqual(sum("persist-credentials: false" in e for e in errs), 2, errs)

        # 2. Ruleset main-branch bypasses: enforcement=disabled, exclude=refs/heads/main, bypass_actors, duplicate rule type, missing status checks.
        with self._temp_repo() as root:
            rs = root / ".github/rulesets/main-brand-assets.json"
            data = json.loads(rs.read_text(encoding="utf-8"))
            data["enforcement"] = "disabled"
            data["conditions"]["ref_name"]["exclude"] = ["refs/heads/main"]
            data["bypass_actors"] = [{"actor_id": 1, "actor_type": "RepositoryRole"}]
            data["rules"] = [r for r in data["rules"] if r.get("type") != "required_status_checks"]
            data["rules"].append({"type": "deletion"})
            rs.write_text(json.dumps(data, indent=2), encoding="utf-8")
            rs_errs = mod.check_repo(root)
            for expected in (
                "must set enforcement='active'",
                "must not exclude 'refs/heads/main'",
                "must not declare bypass_actors",
                "must include 'required_status_checks' rule",
                "duplicate rule type 'deletion'",
            ):
                self.assertTrue(any(expected in e for e in rs_errs), (expected, rs_errs))

    def test_r2_adversarial_escapes_zero_indent_on_expressions_multiline_run_and_main_ruleset(self) -> None:
        # 1. Double-quoted YAML Unicode escapes in keys & triggers caught.
        wf_esc = r'''name: EscapeBypass
"\u006fn": ["pull_request_\u0074arget"]
permissions:
  contents: read
jobs:
  evil:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    "\u0070ermissions": write-all
    steps:
      - "\u0075ses": actions/checkout@v4
      - "\u0072un": echo "${{ format('{0}', github['event']['pull_request']['title']) }}"
'''
        _, esc_errs = mod._parse_workflow(wf_esc, "esc.yml")
        for expected in (
            "pull_request_target",
            "forbidden job-level `permissions: write-all`",
            "unpinned action 'actions/checkout@v4'",
            "untrusted GitHub expression interpolation",
        ):
            self.assertTrue(any(expected in e for e in esc_errs), (expected, esc_errs))

        # 2. Zero-indented sequence under on: + bracket/function/toJSON + multiline plain run + spoofed persist-credentials.
        wf_zero_on = """name: ZeroIndentAndMultiline
on:
- push
- pull_request_target
permissions:
  contents: read
jobs:
  tricky:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: "persist-credentials: false"
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with: { ref: "persist-credentials: false" }
      - name: MultilinePlain
        run: echo ok
          && echo "${{ '' || github['head_ref'] }}"
      - name: ToJsonEvent
        run: echo "${{ toJSON(github.event) }}"
"""
        _, zero_errs = mod._parse_workflow(wf_zero_on, "zero_on.yml")
        self.assertTrue(any("pull_request_target" in e for e in zero_errs), zero_errs)
        self.assertTrue(any("persist-credentials: false" in e for e in zero_errs), zero_errs)
        self.assertTrue(any("multiline `run:` command" in e for e in zero_errs), zero_errs)
        self.assertTrue(any("untrusted GitHub expression interpolation in `run:` command" in e for e in zero_errs), zero_errs)

        # 3. Flow step string-value spoof for persist-credentials rejected.
        wf_flow_spoof = """name: FlowSpoof
on: [push]
permissions:
  contents: read
jobs:
  ok:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps: [{ name: "persist-credentials: false", uses: "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1" }]
"""
        _, spoof_errs = mod._parse_workflow(wf_flow_spoof, "flow_spoof.yml")
        self.assertTrue(any("persist-credentials: false" in e for e in spoof_errs), spoof_errs)

        # 4. Ruleset targeting staging only (no main ruleset) + ? glob exclude + duplicate JSON keys rejected.
        with self._temp_repo() as root:
            rs = root / ".github/rulesets/main-brand-assets.json"
            data = json.loads(rs.read_text(encoding="utf-8"))
            data["conditions"]["ref_name"]["include"] = ["refs/heads/staging"]
            rs.write_text(json.dumps(data, indent=2), encoding="utf-8")
            errs_no_main = mod.check_repo(root)
            self.assertTrue(any("at least one active ruleset targeting 'refs/heads/main'" in e for e in errs_no_main), errs_no_main)

            data["conditions"]["ref_name"]["include"] = ["refs/heads/main"]
            data["conditions"]["ref_name"]["exclude"] = ["refs/heads/mai?"]
            rs.write_text(json.dumps(data, indent=2), encoding="utf-8")
            errs_glob = mod.check_repo(root)
            self.assertTrue(any("must not exclude 'refs/heads/mai?'" in e for e in errs_glob), errs_glob)


if __name__ == "__main__":
    unittest.main()
