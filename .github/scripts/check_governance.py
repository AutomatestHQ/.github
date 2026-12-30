#!/usr/bin/env python3
"""Validate AutomatestHQ/.github rulesets, pinned Node 24 workflow actions, and org community health defaults."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

PINNED_ACTION_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$")
DEPRECATED_NODE_COMMENT_RE = re.compile(r"\bnode(?:\.js)?\s*(?:12|16|20)\b", re.IGNORECASE)
FLOW_USES_RE = re.compile(r"(?:^|[{,\s])['\"]?uses['\"]?\s*:\s*(['\"]?)([^'\"}\],\s]+)\1")

# Verified Node 24 commit SHAs for core GitHub Actions (fail-closed allowlist for core actions).
APPROVED_NODE24_CORE_ACTIONS: dict[str, frozenset[str]] = {
    "actions/checkout": frozenset({
        "3d3c42e5aac5ba805825da76410c181273ba90b1",  # v7.0.1, node24
    }),
    "actions/setup-python": frozenset({
        "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",  # v7.1.0, node24
    }),
}

DEPRECATED_ACTION_SHAS: dict[str, str] = {
    "actions/checkout@11d5960a326750d5838078e36cf38b85af677262": "actions/checkout v4 (Node 20)",
    "actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11": "actions/checkout v4 (Node 20)",
    "actions/checkout@692973e3d937129bcbf40652eb9f2f61becf3332": "actions/checkout v4 (Node 20)",
    "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065": "actions/setup-python v5 (Node 20)",
    "actions/setup-python@0b93645e9fea7318ecaed2b359559ac225c90a2b": "actions/setup-python v5 (Node 20)",
    "actions/setup-python@ece7cb06caefa5fff74198d8649806c4678c61a1": "actions/setup-python v5 (Node 20)",
}

ALLOWED_RULESET_TARGETS = frozenset({"branch", "tag", "push"})
ALLOWED_RULESET_ENFORCEMENTS = frozenset({"active", "evaluate", "disabled"})
ALLOWED_RULE_TYPES = frozenset({
    "branch_name_pattern",
    "commit_author_email_pattern",
    "commit_message_pattern",
    "committer_email_pattern",
    "creation",
    "deletion",
    "merge_queue",
    "non_fast_forward",
    "pull_request",
    "required_deployments",
    "required_linear_history",
    "required_signatures",
    "required_status_checks",
    "tag_name_pattern",
    "update",
    "workflows",
})

REQUIRED_COMMUNITY_HEALTH_FILES = (
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
    "SUPPORT.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/feature_request.yml",
)

FORBIDDEN_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local home path", re.compile(r"(?:^|[\s'\"(])(?:/home/[A-Za-z0-9_.-]+|/Users/[A-Za-z0-9_.-]+)(?:/|\b)")),
    ("Windows user path", re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9_.-]+")),
    ("private holdout marker", re.compile(r"\b(?:ChaosGauge-private|gauge-holdouts|opaque_receipt\.json)\b")),
)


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


def _split_yaml_comment(line: str) -> tuple[str, str]:
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip(), line[i:]
        i += 1
    return line.rstrip(), ""


def _is_block_scalar_header(stripped: str) -> bool:
    if ":" not in stripped:
        return False
    _, rhs = stripped.split(":", 1)
    rhs = rhs.strip()
    return bool(re.match(r"^[|>][+-]?\d*$", rhs))


def _validate_action_ref(action_ref: str, comment: str, label: str, lineno: int, errors: list[str]) -> str | None:
    if action_ref.startswith("./") or action_ref.startswith("docker://"):
        return None
    if not PINNED_ACTION_RE.match(action_ref):
        errors.append(
            f"{label}:{lineno}: unpinned action '{action_ref}' (must pin to 40-char lowercase commit SHA)"
        )
        return None
    action_name, sha = action_ref.split("@", 1)
    if action_ref in DEPRECATED_ACTION_SHAS:
        errors.append(
            f"{label}:{lineno}: deprecated Node 20 action pin '{action_ref}' ({DEPRECATED_ACTION_SHAS[action_ref]})"
        )
    elif action_name in APPROVED_NODE24_CORE_ACTIONS and sha not in APPROVED_NODE24_CORE_ACTIONS[action_name]:
        errors.append(
            f"{label}:{lineno}: unapproved or non-Node24 commit SHA for '{action_name}' ('{sha}')"
        )
    if DEPRECATED_NODE_COMMENT_RE.search(comment):
        errors.append(
            f"{label}:{lineno}: action '{action_ref}' references deprecated Node runtime in comment '{comment.strip()}'"
        )
    return action_name


def _scan_leaks(text: str, label: str, errors: list[str]) -> None:
    for leak_name, pat in FORBIDDEN_LEAK_PATTERNS:
        if pat.search(text):
            errors.append(f"{label}: contains forbidden {leak_name}")


def _parse_workflow(text: str, label: str) -> tuple[set[str], list[str]]:
    """Parse a GitHub Actions workflow without third-party YAML deps and return (job_contexts, errors)."""
    errors: list[str] = []
    _scan_leaks(text, label, errors)
    job_contexts: set[str] = set()
    lines = text.splitlines()

    has_top_permissions = False
    permissions_valid = False
    in_top_permissions = False

    in_jobs = False
    current_job_id: str | None = None
    current_job_display_name: str | None = None
    current_job_indent: int | None = None
    current_job_child_indent: int | None = None
    current_job_has_timeout = False
    current_job_has_steps = False

    in_steps = False
    steps_key_indent = -1
    step_item_indent: int | None = None
    step_uses_action: str | None = None
    step_uses_line = 0
    step_in_with = False
    step_with_indent = -1
    step_persist_credentials_false = False

    block_scalar_parent_indent: int | None = None

    def _finalize_step() -> None:
        nonlocal step_uses_action, step_uses_line, step_in_with, step_with_indent, step_persist_credentials_false
        if step_uses_action == "actions/checkout" and not step_persist_credentials_false:
            errors.append(
                f"{label}:{step_uses_line}: actions/checkout must set `persist-credentials: false`"
            )
        step_uses_action = None
        step_uses_line = 0
        step_in_with = False
        step_with_indent = -1
        step_persist_credentials_false = False

    def _finalize_job() -> None:
        nonlocal current_job_id, current_job_display_name, current_job_child_indent
        nonlocal current_job_has_timeout, current_job_has_steps, in_steps, steps_key_indent, step_item_indent
        _finalize_step()
        if current_job_id is not None:
            # GitHub reports job `name:` when set, otherwise `job_id`.
            job_contexts.add(current_job_display_name or current_job_id)
            if not current_job_has_timeout:
                errors.append(f"{label}: job '{current_job_id}' missing positive integer `timeout-minutes`")
            if not current_job_has_steps:
                errors.append(f"{label}: job '{current_job_id}' has no steps")
        current_job_id = None
        current_job_display_name = None
        current_job_child_indent = None
        current_job_has_timeout = False
        current_job_has_steps = False
        in_steps = False
        steps_key_indent = -1
        step_item_indent = None

    for lineno, raw_line in enumerate(lines, start=1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            errors.append(f"{label}:{lineno}: tab indentation is invalid in YAML workflows")
            continue

        stripped_raw = raw_line.strip()
        indent_raw = len(raw_line) - len(raw_line.lstrip(" "))

        if block_scalar_parent_indent is not None:
            if not stripped_raw or indent_raw > block_scalar_parent_indent:
                continue
            block_scalar_parent_indent = None

        code, comment = _split_yaml_comment(raw_line)
        stripped = code.strip()
        if not stripped:
            continue
        indent = len(code) - len(code.lstrip(" "))

        if in_top_permissions and indent == 0:
            in_top_permissions = False

        if in_top_permissions and indent > 0:
            m_perm = re.match(r"^[A-Za-z0-9_-]+:\s*(read|none|write)\s*$", stripped)
            if not m_perm:
                errors.append(f"{label}:{lineno}: invalid top-level permission scope '{stripped}'")
            elif m_perm.group(1) == "write":
                errors.append(f"{label}:{lineno}: top-level permission must be least-privilege (no 'write': '{stripped}')")
            else:
                permissions_valid = True
            continue

        if indent == 0:
            if stripped.startswith("permissions:"):
                has_top_permissions = True
                rhs = stripped.split(":", 1)[1].strip()
                if not rhs:
                    in_top_permissions = True
                elif rhs == "read-all" or rhs == "{}":
                    permissions_valid = True
                elif rhs == "write-all":
                    errors.append(f"{label}:{lineno}: forbidden `permissions: write-all`")
                else:
                    errors.append(f"{label}:{lineno}: unsupported top-level permissions value '{rhs}'")
                continue
            if stripped == "jobs:":
                in_jobs = True
                continue
            elif in_jobs:
                _finalize_job()
                in_jobs = False

        if not in_jobs:
            if _is_block_scalar_header(stripped):
                block_scalar_parent_indent = indent
            continue

        # Detect new job header (direct child under jobs:)
        if indent > 0 and (current_job_indent is None or indent == current_job_indent):
            if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*:\s*$", stripped):
                current_job_indent = indent
                _finalize_job()
                current_job_id = stripped[:-1]
                continue

        if current_job_id is None or current_job_indent is None:
            continue

        if current_job_child_indent is None and indent > current_job_indent:
            current_job_child_indent = indent

        # Leaving steps block when returning to job-child indent
        if in_steps and indent <= steps_key_indent:
            _finalize_step()
            in_steps = False
            step_item_indent = None

        # Job-level keys
        if current_job_child_indent is not None and indent == current_job_child_indent and not in_steps:
            if stripped.startswith("name:"):
                job_name = stripped.split(":", 1)[1].strip().strip("'\"")
                if job_name:
                    current_job_display_name = job_name
            elif stripped.startswith("timeout-minutes:"):
                val_str = stripped.split(":", 1)[1].strip()
                if val_str.isdigit() and int(val_str) > 0:
                    current_job_has_timeout = True
                else:
                    errors.append(
                        f"{label}:{lineno}: job '{current_job_id}' timeout-minutes must be a positive integer"
                    )
            elif stripped.startswith("steps:"):
                current_job_has_steps = True
                rhs = stripped.split(":", 1)[1].strip()
                if rhs:
                    # Flow-style steps: e.g. steps: [{ uses: actions/checkout@v4 }]
                    for fm in FLOW_USES_RE.finditer(rhs):
                        act = _validate_action_ref(fm.group(2), comment, label, lineno, errors)
                        if act == "actions/checkout" and not re.search(
                            r"persist-credentials\s*:\s*['\"]?false['\"]?", rhs, re.IGNORECASE
                        ):
                            errors.append(
                                f"{label}:{lineno}: actions/checkout must set `persist-credentials: false`"
                            )
                else:
                    in_steps = True
                    steps_key_indent = indent
            if _is_block_scalar_header(stripped):
                block_scalar_parent_indent = indent
            continue

        if not in_steps:
            if _is_block_scalar_header(stripped):
                block_scalar_parent_indent = indent
            continue

        # Inside steps:
        if stripped.startswith("- ") or stripped == "-":
            if step_item_indent is None or indent == step_item_indent:
                _finalize_step()
                step_item_indent = indent
                item_body = stripped[1:].strip()
                if not item_body:
                    continue
                if item_body.startswith("{"):
                    for fm in FLOW_USES_RE.finditer(item_body):
                        act = _validate_action_ref(fm.group(2), comment, label, lineno, errors)
                        if act == "actions/checkout" and not re.search(
                            r"persist-credentials\s*:\s*['\"]?false['\"]?", item_body, re.IGNORECASE
                        ):
                            errors.append(
                                f"{label}:{lineno}: actions/checkout must set `persist-credentials: false`"
                            )
                    continue
                # Treat inline `- key: val` as a step property at effective indent (indent + 2)
                key_indent = indent + 2
                line_body = item_body
            else:
                # Nested list inside a step (e.g., under a key)
                if _is_block_scalar_header(stripped):
                    block_scalar_parent_indent = indent
                continue
        else:
            key_indent = indent
            line_body = stripped

        # Close step `with:` block if indentation dropped back to step key level
        if step_in_with and key_indent <= step_with_indent:
            step_in_with = False

        if step_in_with and key_indent > step_with_indent:
            m_pc = re.match(r"^persist-credentials:\s*(.+)$", line_body)
            if m_pc and m_pc.group(1).strip().strip("'\"").lower() == "false":
                step_persist_credentials_false = True
            if _is_block_scalar_header(line_body):
                block_scalar_parent_indent = key_indent
            continue

        # Step-level keys (order-independent: name/id/with/uses/run in any order!)
        m_uses = re.match(r"^uses:\s*(.+)$", line_body)
        if m_uses:
            action_ref = m_uses.group(1).strip().strip("'\"")
            act = _validate_action_ref(action_ref, comment, label, lineno, errors)
            if act is not None:
                step_uses_action = act
                step_uses_line = lineno
            continue

        if re.match(r"^with:\s*$", line_body):
            step_in_with = True
            step_with_indent = key_indent
            continue
        m_with_inline = re.match(r"^with:\s*(\{.*\})\s*$", line_body)
        if m_with_inline:
            if re.search(r"persist-credentials\s*:\s*['\"]?false['\"]?", m_with_inline.group(1), re.IGNORECASE):
                step_persist_credentials_false = True
            continue

        if _is_block_scalar_header(line_body):
            block_scalar_parent_indent = key_indent

    _finalize_job()

    if not has_top_permissions:
        errors.append(f"{label}: missing top-level `permissions:` declaration")
    elif not permissions_valid:
        errors.append(f"{label}: top-level `permissions:` must declare explicit least-privilege scopes")
    if not job_contexts:
        errors.append(f"{label}: no jobs discovered")

    return job_contexts, errors


def check_workflows(root: Path) -> tuple[set[str], list[str]]:
    wf_dir = root / ".github" / "workflows"
    if _has_parent_symlink(wf_dir, root) or not wf_dir.is_dir():
        return set(), [".github/workflows: missing or symlink directory"]
    files = sorted(
        p for p in wf_dir.iterdir()
        if p.suffix.lower() in {".yml", ".yaml"} or p.is_symlink()
    )
    if not files:
        return set(), [".github/workflows: no workflow files found"]

    all_contexts: set[str] = set()
    errors: list[str] = []
    for wf in files:
        label = f".github/workflows/{wf.name}"
        text, err = _read_contained_text(wf, root, label)
        if err or text is None:
            errors.append(err or f"{label}: unreadable")
            continue
        contexts, wf_errs = _parse_workflow(text, label)
        all_contexts |= contexts
        errors.extend(wf_errs)
    return all_contexts, errors


def check_rulesets(root: Path, workflow_contexts: set[str], require_rulesets: bool = True) -> list[str]:
    rs_dir = root / ".github" / "rulesets"
    if not rs_dir.exists() and not rs_dir.is_symlink():
        return [".github/rulesets: missing rulesets directory"] if require_rulesets else []
    if _has_parent_symlink(rs_dir, root) or not rs_dir.is_dir():
        return [".github/rulesets: symlink or not a directory"]

    json_files = sorted(p for p in rs_dir.iterdir() if p.suffix.lower() == ".json" or p.is_symlink())
    if not json_files:
        return [".github/rulesets: no *.json ruleset definitions found"] if require_rulesets else []

    errors: list[str] = []
    for rs_path in json_files:
        label = f".github/rulesets/{rs_path.name}"
        text, err = _read_contained_text(rs_path, root, label)
        if err or text is None:
            errors.append(err or f"{label}: unreadable")
            continue
        _scan_leaks(text, label, errors)
        try:
            data: Any = json.loads(text)
        except ValueError as exc:
            errors.append(f"{label}: invalid JSON ({exc})")
            continue
        if not isinstance(data, dict):
            errors.append(f"{label}: root must be a JSON object")
            continue

        name = data.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append(f"{label}: 'name' must be a non-empty string")
        target = data.get("target")
        if target not in ALLOWED_RULESET_TARGETS:
            errors.append(f"{label}: 'target' must be one of {sorted(ALLOWED_RULESET_TARGETS)}, got {target!r}")
        enforcement = data.get("enforcement")
        if enforcement not in ALLOWED_RULESET_ENFORCEMENTS:
            errors.append(
                f"{label}: 'enforcement' must be one of {sorted(ALLOWED_RULESET_ENFORCEMENTS)}, got {enforcement!r}"
            )

        conditions = data.get("conditions")
        ref_name = conditions.get("ref_name") if isinstance(conditions, dict) else None
        if not isinstance(ref_name, dict):
            errors.append(f"{label}: 'conditions.ref_name' must be an object")
        else:
            inc = ref_name.get("include")
            exc = ref_name.get("exclude")
            if not isinstance(inc, list) or not inc or not all(isinstance(x, str) and x.strip() for x in inc):
                errors.append(f"{label}: 'conditions.ref_name.include' must be a non-empty list of strings")
            if not isinstance(exc, list) or not all(isinstance(x, str) for x in exc):
                errors.append(f"{label}: 'conditions.ref_name.exclude' must be a list of strings")

        rules = data.get("rules")
        if not isinstance(rules, list) or not rules:
            errors.append(f"{label}: 'rules' must be a non-empty list")
            continue

        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                errors.append(f"{label}: rules[{idx}] must be an object")
                continue
            rtype = rule.get("type")
            if not isinstance(rtype, str) or rtype not in ALLOWED_RULE_TYPES:
                errors.append(f"{label}: rules[{idx}].type invalid ({rtype!r})")
                continue
            if rtype == "required_status_checks":
                params = rule.get("parameters")
                if not isinstance(params, dict):
                    errors.append(f"{label}: rules[{idx}].parameters must be an object")
                    continue
                if not isinstance(params.get("strict_required_status_checks_policy"), bool):
                    errors.append(
                        f"{label}: rules[{idx}].parameters.strict_required_status_checks_policy must be a boolean"
                    )
                checks = params.get("required_status_checks")
                if not isinstance(checks, list) or not checks:
                    errors.append(
                        f"{label}: rules[{idx}].parameters.required_status_checks must be a non-empty list"
                    )
                    continue
                for cidx, chk in enumerate(checks):
                    if not isinstance(chk, dict):
                        errors.append(f"{label}: rules[{idx}].required_status_checks[{cidx}] must be an object")
                        continue
                    ctx = chk.get("context")
                    if not isinstance(ctx, str) or not ctx.strip():
                        errors.append(
                            f"{label}: rules[{idx}].required_status_checks[{cidx}].context must be a non-empty string"
                        )
                    elif workflow_contexts and ctx not in workflow_contexts:
                        errors.append(
                            f"{label}: rules[{idx}].required_status_checks[{cidx}].context '{ctx}' not found in workflow jobs {sorted(workflow_contexts)}"
                        )
                    if "integration_id" in chk:
                        iid = chk["integration_id"]
                        if isinstance(iid, bool) or not isinstance(iid, int) or iid <= 0:
                            errors.append(
                                f"{label}: rules[{idx}].required_status_checks[{cidx}].integration_id must be a positive integer"
                            )
    return errors


def check_community_health(root: Path, required_files: tuple[str, ...] = REQUIRED_COMMUNITY_HEALTH_FILES) -> list[str]:
    errors: list[str] = []
    for rel in required_files:
        text, err = _read_contained_text(root / rel, root, rel)
        if err or text is None:
            errors.append(err or f"{rel}: unreadable")
            continue
        if len(text.strip()) < 40:
            errors.append(f"{rel}: content too short to be a valid community health default")
            continue
        _scan_leaks(text, rel, errors)

        if rel == "SECURITY.md":
            low = text.lower()
            if "do not open a public" not in low or "advisories" not in low:
                errors.append("SECURITY.md: must instruct reporters to use private advisories, not public issues")
        elif rel == "CODE_OF_CONDUCT.md":
            low = text.lower()
            if "our pledge" not in low or "enforcement" not in low:
                errors.append("CODE_OF_CONDUCT.md: must include Our Pledge and Enforcement sections")
        elif rel == "SUPPORT.md":
            if "docs.automatest.org" not in text or "SECURITY.md" not in text:
                errors.append("SUPPORT.md: must reference docs.automatest.org and SECURITY.md")
        elif rel == ".github/PULL_REQUEST_TEMPLATE.md":
            low = text.lower()
            if "anti-contract-theater" not in low or "e2e" not in low:
                errors.append(".github/PULL_REQUEST_TEMPLATE.md: must include anti-contract-theater & E2E verification checklist")
            if "no secrets" not in low:
                errors.append(".github/PULL_REQUEST_TEMPLATE.md: must include a no-secrets hygiene check")
        elif rel == ".github/ISSUE_TEMPLATE/config.yml":
            if "contact_links:" not in text or "SECURITY.md" not in text:
                errors.append(".github/ISSUE_TEMPLATE/config.yml: must define contact_links pointing to SECURITY.md")
        elif rel.startswith(".github/ISSUE_TEMPLATE/") and rel.endswith(".yml"):
            for req_key in ("name:", "description:", "body:"):
                if not re.search(rf"^{re.escape(req_key)}", text, re.MULTILINE):
                    errors.append(f"{rel}: missing required GitHub issue form key '{req_key}'")
    return errors


def check_repo(root: Path) -> list[str]:
    root = root.resolve()
    workflow_contexts, wf_errs = check_workflows(root)
    rs_errs = check_rulesets(root, workflow_contexts, require_rulesets=True)
    ch_errs = check_community_health(root)
    return wf_errs + rs_errs + ch_errs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = ap.parse_args()
    errors = check_repo(args.root)
    if errors:
        print(f"GOVERNANCE_FAIL ({len(errors)}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print("GOVERNANCE_PASS: rulesets, pinned Node 24 actions, and org community health defaults verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
