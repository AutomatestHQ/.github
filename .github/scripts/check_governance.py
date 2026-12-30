#!/usr/bin/env python3
"""Validate AutomatestHQ/.github rulesets, pinned Node 24 workflow actions, and org community health defaults."""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

PINNED_ACTION_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$")
DOCKER_PINNED_RE = re.compile(r"^docker://[^\s@]+@sha256:[0-9a-f]{64}$", re.IGNORECASE)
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
    "github/codeql-action/init": frozenset({
        "536ab0cf61cdc964bbc218ac93b5274e7c297b2c",  # v4.39.7, node24
    }),
    "github/codeql-action/analyze": frozenset({
        "536ab0cf61cdc964bbc218ac93b5274e7c297b2c",  # v4.39.7, node24
    }),
    "github/codeql-action/upload-sarif": frozenset({
        "536ab0cf61cdc964bbc218ac93b5274e7c297b2c",  # v4.39.7, node24
    }),
    "zizmorcore/zizmor-action": frozenset({
        "1e39f8d373aa54ec2f761ee0c382a90848d21b38",  # v0.10.0, composite+node24
    }),
}

ALLOWED_JOB_WRITE_SCOPES = frozenset({"security-events"})
_GHA_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.S)
_UNTRUSTED_EXPR_INNER_RE = re.compile(
    r"(?:\bgithub\.event\b|\bgithub\.(?:head_ref|base_ref|ref_name)\b|\bgithub\s*\[\s*['\"](?:event|head_ref|base_ref|ref_name)['\"]\s*\]|\binputs\b)",
    re.IGNORECASE,
)
DANGEROUS_TRIGGER_RE = re.compile(r"\bpull_request_target\b")
ALLOWED_DEPENDABOT_INTERVALS = frozenset({"daily", "weekly", "monthly"})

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
    ".github/ISSUE_TEMPLATE/epic_feature.yml",
)

CANONICAL_CALIBER_PRODUCT_NAMES: tuple[str, ...] = (
    "SHAFT Engine",
    "Chaos Engine",
    "Chaos Control",
    "Chaos Terminal",
    "Chaos Cut",
    "Chaos VR",
    "Chaos Hub",
)
_JOINED_CHAOS_PRODUCT_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:Chaos(?:Control|Terminal|VR|Hub|Engine|Cut)|ShaftEngine)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_BLOCK_SCALAR_HEADER_RE = re.compile(r"^([|>])(?:([+-])([1-9]?)|([1-9])([+-]?))?$")
_YAML11_BOOL_TRAP = frozenset({"yes", "no", "on", "off", "y", "n"})
_ISSUE_FORM_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_ISSUE_FORM_TOP_KEYS = frozenset({"name", "description", "title", "labels", "assignees", "projects", "type", "body"})
_ISSUE_FORM_ELEM_KEYS = frozenset({"type", "id", "attributes", "validations"})
_ISSUE_FORM_ATTR_KEYS: dict[str, frozenset[str]] = {
    "markdown": frozenset({"value"}),
    "input": frozenset({"label", "description", "placeholder", "value"}),
    "textarea": frozenset({"label", "description", "placeholder", "value", "render"}),
    "dropdown": frozenset({"label", "description", "multiple", "default", "options"}),
    "checkboxes": frozenset({"label", "description", "options"}),
}
_ISSUE_CONFIG_KEYS = frozenset({"blank_issues_enabled", "contact_links"})
_CONTACT_LINK_KEYS = frozenset({"name", "url", "about"})

FORBIDDEN_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local home path", re.compile(r"(?:^|[\s'\"(=>])(?:/home/[A-Za-z0-9_.-]+|/Users/[A-Za-z0-9_.-]+)(?:/|\b)")),
    ("Windows user path", re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9_.-]+")),
    ("private holdout marker", re.compile(r"\b(?:ChaosGauge-private|gauge-holdouts|opaque_receipt\.json)\b")),
    ("client hrsd-* identifier", re.compile(r"(?<![a-z0-9])hrsd(?:[-_a-z0-9]*)", re.IGNORECASE)),
    ("private automatest-brain repo URL", re.compile(r"(?:github\.com|raw\.githubusercontent\.com|api\.github\.com)(?::\d+)?[^\s\"'<>)]*automatest-brain\b", re.IGNORECASE)),
    ("private omg-brain repo URL", re.compile(r"(?:github\.com|raw\.githubusercontent\.com|api\.github\.com)(?::\d+)?[^\s\"'<>)]*omg-brain\b", re.IGNORECASE)),
    ("private course repo URL", re.compile(r"(?:github\.com|raw\.githubusercontent\.com|api\.github\.com)(?::\d+)?[^\s\"'<>)]*automatest-selenium-webdriver-course\b", re.IGNORECASE)),
    ("private chaos-hub repo URL", re.compile(r"(?:raw\.githubusercontent\.com(?::\d+)?/+|api\.github\.com(?::\d+)?/+repos/+|(?:www\.)?github\.com(?::\d+)?[:/]+)AutomatestHQ/+chaos-hub(?![a-zA-Z0-9_-])", re.IGNORECASE)),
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


def _decode_yaml_quoted_scalar(raw: str) -> str:
    """Decode YAML single-quoted ('') or double-quoted (\\uXXXX, \\xXX, \\UXXXXXXXX, etc.) scalar."""
    s = raw.strip()
    if len(s) < 2 or s[0] != s[-1] or s[0] not in ("'", '"'):
        return s
    if s[0] == "'":
        return s[1:-1].replace("''", "'")
    inner = s[1:-1]
    out: list[str] = []
    esc_simple = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "0": "\0", " ": " "}
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if nxt in esc_simple:
                out.append(esc_simple[nxt])
                i += 2
            elif nxt == "x" and i + 4 <= n:
                try:
                    out.append(chr(int(inner[i + 2 : i + 4], 16)))
                    i += 4
                except ValueError:
                    out.append(ch)
                    i += 1
            elif nxt == "u" and i + 6 <= n:
                try:
                    out.append(chr(int(inner[i + 2 : i + 6], 16)))
                    i += 6
                except ValueError:
                    out.append(ch)
                    i += 1
            elif nxt == "U" and i + 10 <= n:
                try:
                    out.append(chr(int(inner[i + 2 : i + 10], 16)))
                    i += 10
                except ValueError:
                    out.append(ch)
                    i += 1
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _decode_inline_yaml_escapes(text: str) -> str:
    """Decode any double-quoted YAML escape sequences inside a line (for trigger/flow scanning)."""
    def _repl(m: re.Match[str]) -> str:
        return '"' + _decode_yaml_quoted_scalar(m.group(0)) + '"'
    return re.sub(r'"(?:\\.|[^"\\])*"', _repl, text)


def _has_untrusted_run_expr(text: str) -> bool:
    decoded = _decode_inline_yaml_escapes(text)
    for candidate in (text, decoded):
        for m in _GHA_EXPR_RE.finditer(candidate):
            if _UNTRUSTED_EXPR_INNER_RE.search(m.group(1)):
                return True
    return False


def _has_dangerous_trigger(text: str) -> bool:
    return bool(DANGEROUS_TRIGGER_RE.search(text) or DANGEROUS_TRIGGER_RE.search(_decode_inline_yaml_escapes(text)))


def _is_block_scalar_header(stripped: str) -> bool:
    kv = _split_workflow_kv(stripped)
    if kv is None:
        return False
    return bool(_BLOCK_SCALAR_HEADER_RE.match(kv[1].strip()))


def _split_workflow_kv(text: str) -> tuple[str, str] | None:
    """Split a YAML mapping line `key: value`, decoding single/double-quoted keys (incl. \\uXXXX)."""
    in_sq = False
    in_dq = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
        elif in_dq:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_dq = False
        else:
            if ch == "'":
                in_sq = True
            elif ch == '"':
                in_dq = True
            elif ch == ":" and (i + 1 == n or text[i + 1].isspace()):
                raw_key = text[:i].strip()
                if not raw_key:
                    return None
                key = _decode_yaml_quoted_scalar(raw_key)
                return key, text[i + 1 :].strip()
        i += 1
    return None


def _parse_flow_map_top_kv(flow_obj: str) -> dict[str, str]:
    """Parse top-level `key: value` entries of a YAML flow mapping `{...}` respecting quotes and nesting."""
    s = flow_obj.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return {}
    inner = s[1:-1]
    entries: list[str] = []
    cur: list[str] = []
    in_sq = False
    in_dq = False
    depth = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if in_sq:
            cur.append(ch)
            if ch == "'":
                if i + 1 < n and inner[i + 1] == "'":
                    cur.append("'")
                    i += 2
                    continue
                in_sq = False
        elif in_dq:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(inner[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
        else:
            if ch == "'":
                in_sq = True
                cur.append(ch)
            elif ch == '"':
                in_dq = True
                cur.append(ch)
            elif ch in ("{", "["):
                depth += 1
                cur.append(ch)
            elif ch in ("}", "]"):
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch == "," and depth == 0:
                entries.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        entries.append(tail)

    out: dict[str, str] = {}
    for entry in entries:
        kv = _split_workflow_kv(entry)
        if kv is not None:
            out[kv[0]] = kv[1]
    return out


def _flow_with_has_persist_credentials_false(with_flow: str) -> bool:
    """Structurally verify `persist-credentials: false` is a direct key inside a `with: {...}` flow map."""
    wmap = _parse_flow_map_top_kv(with_flow)
    raw = wmap.get("persist-credentials")
    if raw is None:
        return False
    return _decode_yaml_quoted_scalar(raw).strip().lower() == "false"


def _flow_bracket_delta(text: str) -> int:
    """Count net open/close brackets [] and braces {} outside single/double quotes."""
    in_sq = False
    in_dq = False
    delta = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
        elif in_dq:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_dq = False
        else:
            if ch == "'":
                in_sq = True
            elif ch == '"':
                in_dq = True
            elif ch in ("[", "{"):
                delta += 1
            elif ch in ("]", "}"):
                delta -= 1
        i += 1
    return delta


def _extract_flow_objects(text: str) -> list[str]:
    """Extract top-level `{...}` flow mapping objects from a flow step list."""
    objs: list[str] = []
    in_sq = False
    in_dq = False
    depth = 0
    start: int | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
        elif in_dq:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_dq = False
        else:
            if ch == "'":
                in_sq = True
            elif ch == '"':
                in_dq = True
            elif ch == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0 and start is not None:
                    objs.append(text[start : i + 1])
                    start = None
        i += 1
    return objs


def _validate_flow_step_chunk(chunk: str, comment: str, label: str, lineno: int, errors: list[str]) -> None:
    """Audit each flow step `{...}` structurally & independently (no cross-step or string-value bleed)."""
    step_objs = _extract_flow_objects(chunk)
    if not step_objs:
        decoded = _decode_inline_yaml_escapes(chunk)
        for fm in FLOW_USES_RE.finditer(decoded):
            act = _validate_action_ref(fm.group(2), comment, label, lineno, errors)
            if act == "actions/checkout":
                errors.append(f"{label}:{lineno}: actions/checkout must set `persist-credentials: false`")
        if _has_untrusted_run_expr(chunk):
            errors.append(
                f"{label}:{lineno}: untrusted GitHub expression interpolation in flow `run:` step (use env: instead)"
            )
        return
    for obj in step_objs:
        smap = _parse_flow_map_top_kv(obj)
        if "uses" in smap:
            action_ref = _decode_yaml_quoted_scalar(smap["uses"])
            act = _validate_action_ref(action_ref, comment, label, lineno, errors)
            if act == "actions/checkout":
                with_val = smap.get("with", "")
                if not (with_val.startswith("{") and _flow_with_has_persist_credentials_false(with_val)):
                    errors.append(
                        f"{label}:{lineno}: actions/checkout must set `persist-credentials: false`"
                    )
        if "run" in smap and _has_untrusted_run_expr(smap["run"]):
            errors.append(
                f"{label}:{lineno}: untrusted GitHub expression interpolation in flow `run:` step (use env: instead)"
            )
        # Recursively check nested flow steps (e.g. flow-style job mapping containing `steps: [...]`).
        if "steps" in smap:
            _validate_flow_step_chunk(smap["steps"], comment, label, lineno, errors)


def _validate_action_ref(action_ref: str, comment: str, label: str, lineno: int, errors: list[str]) -> str | None:
    if action_ref.startswith("./"):
        return None
    if action_ref.lower().startswith("docker://"):
        if not DOCKER_PINNED_RE.match(action_ref):
            errors.append(
                f"{label}:{lineno}: unpinned docker action '{action_ref}' (must pin to @sha256:<64-char hex digest>)"
            )
        return None
    if not PINNED_ACTION_RE.match(action_ref):
        errors.append(
            f"{label}:{lineno}: unpinned action '{action_ref}' (must pin to 40-char lowercase commit SHA)"
        )
        return None
    raw_name, sha = action_ref.split("@", 1)
    action_name = raw_name.lower()
    canonical_ref = f"{action_name}@{sha}"
    if canonical_ref in DEPRECATED_ACTION_SHAS:
        errors.append(
            f"{label}:{lineno}: deprecated Node 20 action pin '{action_ref}' ({DEPRECATED_ACTION_SHAS[canonical_ref]})"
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


def _no_dup_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _scan_leaks(text: str, label: str, errors: list[str]) -> None:
    variants = [text]
    cur = text
    for _ in range(4):
        nxt = urllib.parse.unquote(html.unescape(cur))
        if nxt == cur:
            break
        variants.append(nxt)
        cur = nxt
    seen: set[str] = set()
    for variant in variants:
        for leak_name, pat in FORBIDDEN_LEAK_PATTERNS:
            if pat.search(variant):
                msg = f"{label}: contains forbidden {leak_name}"
                if msg not in seen:
                    seen.add(msg)
                    errors.append(msg)


def _scan_decoded_json_leaks(node: Any, label: str, errors: list[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str):
                _scan_leaks(k, label, errors)
            _scan_decoded_json_leaks(v, label, errors)
    elif isinstance(node, list):
        for item in node:
            _scan_decoded_json_leaks(item, label, errors)
    elif isinstance(node, str):
        _scan_leaks(node, label, errors)


def _parse_workflow(text: str, label: str) -> tuple[set[str], list[str]]:
    """Parse a GitHub Actions workflow without third-party YAML deps and return (job_contexts, errors)."""
    errors: list[str] = []
    _scan_leaks(text, label, errors)
    job_contexts: set[str] = set()
    lines = text.splitlines()

    has_top_permissions = False
    permissions_valid = False
    in_top_permissions = False
    in_on_block = False
    on_flow_depth = 0

    in_jobs = False
    current_job_id: str | None = None
    current_job_display_name: str | None = None
    current_job_indent: int | None = None
    current_job_child_indent: int | None = None
    current_job_has_timeout = False
    current_job_has_steps = False
    current_job_uses_reusable = False
    in_job_permissions = False
    job_permissions_indent = -1

    in_steps = False
    steps_key_indent = -1
    step_item_indent: int | None = None
    step_uses_action: str | None = None
    step_uses_line = 0
    step_in_with = False
    step_with_indent = -1
    step_persist_credentials_false = False
    flow_steps_depth = 0
    flow_steps_buf: list[tuple[int, str, str]] = []

    block_scalar_parent_indent: int | None = None
    block_scalar_is_run = False
    multiline_run_indent: int | None = None

    def _flush_flow_steps() -> None:
        nonlocal flow_steps_depth, flow_steps_buf
        if flow_steps_buf:
            combined = " ".join(part for _, part, _ in flow_steps_buf)
            first_line = flow_steps_buf[0][0]
            first_comment = " ".join(c for _, _, c in flow_steps_buf if c)
            _validate_flow_step_chunk(combined, first_comment, label, first_line, errors)
        flow_steps_depth = 0
        flow_steps_buf = []

    def _finalize_step() -> None:
        nonlocal step_uses_action, step_uses_line, step_in_with, step_with_indent
        nonlocal step_persist_credentials_false, multiline_run_indent
        if step_uses_action == "actions/checkout" and not step_persist_credentials_false:
            errors.append(
                f"{label}:{step_uses_line}: actions/checkout must set `persist-credentials: false`"
            )
        step_uses_action = None
        step_uses_line = 0
        step_in_with = False
        step_with_indent = -1
        step_persist_credentials_false = False
        multiline_run_indent = None

    def _finalize_job() -> None:
        nonlocal current_job_id, current_job_display_name, current_job_child_indent
        nonlocal current_job_has_timeout, current_job_has_steps, current_job_uses_reusable
        nonlocal in_job_permissions, job_permissions_indent, in_steps, steps_key_indent, step_item_indent
        _flush_flow_steps()
        _finalize_step()
        if current_job_id is not None:
            # GitHub reports job `name:` when set, otherwise `job_id`.
            job_contexts.add(current_job_display_name or current_job_id)
            if not current_job_uses_reusable:
                if not current_job_has_timeout:
                    errors.append(f"{label}: job '{current_job_id}' missing positive integer `timeout-minutes`")
                if not current_job_has_steps:
                    errors.append(f"{label}: job '{current_job_id}' has no steps")
        current_job_id = None
        current_job_display_name = None
        current_job_child_indent = None
        current_job_has_timeout = False
        current_job_has_steps = False
        current_job_uses_reusable = False
        in_job_permissions = False
        job_permissions_indent = -1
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
                if block_scalar_is_run and _has_untrusted_run_expr(raw_line):
                    errors.append(
                        f"{label}:{lineno}: untrusted GitHub expression interpolation in `run:` block (use env: instead)"
                    )
                continue
            block_scalar_parent_indent = None
            block_scalar_is_run = False

        if multiline_run_indent is not None:
            if not stripped_raw or indent_raw > multiline_run_indent:
                if _has_untrusted_run_expr(raw_line):
                    errors.append(
                        f"{label}:{lineno}: untrusted GitHub expression interpolation in multiline `run:` command (use env: instead)"
                    )
                continue
            multiline_run_indent = None

        code, comment = _split_yaml_comment(raw_line)
        stripped = code.strip()
        if not stripped:
            continue
        indent = len(code) - len(code.lstrip(" "))
        is_seq_line = stripped == "-" or stripped.startswith("- ")

        if on_flow_depth > 0:
            if _has_dangerous_trigger(stripped):
                errors.append(f"{label}:{lineno}: dangerous workflow trigger 'pull_request_target' is forbidden")
            on_flow_depth = max(0, on_flow_depth + _flow_bracket_delta(stripped))
            continue

        if flow_steps_depth > 0:
            flow_steps_buf.append((lineno, stripped, comment))
            flow_steps_depth += _flow_bracket_delta(stripped)
            if flow_steps_depth <= 0:
                _flush_flow_steps()
            continue

        if in_top_permissions and indent == 0:
            in_top_permissions = False
        if in_on_block and indent == 0 and not is_seq_line:
            in_on_block = False

        if in_on_block and (indent > 0 or is_seq_line):
            if _has_dangerous_trigger(stripped):
                errors.append(f"{label}:{lineno}: dangerous workflow trigger 'pull_request_target' is forbidden")
            continue

        if in_top_permissions and indent > 0:
            p_kv = _split_workflow_kv(stripped)
            if p_kv is None or not re.match(r"^[A-Za-z0-9_-]+$", p_kv[0]) or p_kv[1] not in ("read", "none", "write"):
                errors.append(f"{label}:{lineno}: invalid top-level permission scope '{stripped}'")
            elif p_kv[1] == "write":
                errors.append(f"{label}:{lineno}: top-level permission must be least-privilege (no 'write': '{stripped}')")
            else:
                permissions_valid = True
            continue

        if indent == 0:
            top_kv = _split_workflow_kv(stripped)
            if top_kv is not None:
                tkey, trhs = top_kv
                if tkey == "on":
                    if _has_dangerous_trigger(trhs):
                        errors.append(f"{label}:{lineno}: dangerous workflow trigger 'pull_request_target' is forbidden")
                    if not trhs:
                        in_on_block = True
                    else:
                        d = _flow_bracket_delta(trhs)
                        if d > 0:
                            on_flow_depth = d
                    continue
                if tkey == "permissions":
                    has_top_permissions = True
                    trhs_dec = _decode_yaml_quoted_scalar(trhs)
                    if not trhs:
                        in_top_permissions = True
                    elif trhs_dec in ("read-all", "{}"):
                        permissions_valid = True
                    elif trhs_dec == "write-all":
                        errors.append(f"{label}:{lineno}: forbidden `permissions: write-all`")
                    else:
                        errors.append(f"{label}:{lineno}: unsupported top-level permissions value '{trhs}'")
                    continue
                if tkey == "jobs" and not trhs:
                    in_jobs = True
                    continue
                if tkey == "jobs" and trhs:
                    errors.append(f"{label}:{lineno}: flow-style `jobs:` mapping is forbidden")
                    continue
                if in_jobs:
                    _finalize_job()
                    in_jobs = False

        if not in_jobs:
            if _is_block_scalar_header(stripped):
                block_scalar_parent_indent = indent
                block_scalar_is_run = False
            continue

        # Detect new job header (direct child under jobs:)
        if indent > 0 and (current_job_indent is None or indent == current_job_indent):
            j_kv = _split_workflow_kv(stripped)
            if j_kv is not None and re.match(r"^[A-Za-z_][A-Za-z0-9_-]*$", j_kv[0]):
                current_job_indent = indent
                _finalize_job()
                current_job_id = j_kv[0]
                if j_kv[1]:
                    errors.append(f"{label}:{lineno}: flow-style job definition for '{current_job_id}' is forbidden")
                    jmap = _parse_flow_map_top_kv(j_kv[1])
                    if _decode_yaml_quoted_scalar(jmap.get("permissions", "")).lower() == "write-all":
                        errors.append(f"{label}:{lineno}: forbidden job-level `permissions: write-all`")
                    _validate_flow_step_chunk(j_kv[1], comment, label, lineno, errors)
                continue

        if current_job_id is None or current_job_indent is None:
            continue

        if current_job_child_indent is None and indent > current_job_indent:
            current_job_child_indent = indent

        if in_job_permissions and indent <= job_permissions_indent:
            in_job_permissions = False
            job_permissions_indent = -1

        if in_job_permissions and indent > job_permissions_indent:
            jp_kv = _split_workflow_kv(stripped)
            if jp_kv is None or not re.match(r"^[A-Za-z0-9_-]+$", jp_kv[0]) or jp_kv[1] not in ("read", "none", "write"):
                errors.append(f"{label}:{lineno}: invalid job-level permission scope '{stripped}'")
            elif jp_kv[1] == "write" and jp_kv[0] not in ALLOWED_JOB_WRITE_SCOPES:
                errors.append(
                    f"{label}:{lineno}: excessive job-level write permission '{jp_kv[0]}: write' (only {sorted(ALLOWED_JOB_WRITE_SCOPES)} allowed)"
                )
            continue

        # Leaving steps block when returning to or above job-child indent (allow zero-indented `-` sequence at steps_key_indent!)
        if in_steps and (indent < steps_key_indent or (indent == steps_key_indent and not is_seq_line)):
            _finalize_step()
            in_steps = False
            step_item_indent = None

        # Job-level keys
        if current_job_child_indent is not None and indent == current_job_child_indent and not in_steps:
            jk = _split_workflow_kv(stripped)
            if jk is not None:
                jkey, jrhs = jk
                if jkey == "name":
                    job_name = _decode_yaml_quoted_scalar(jrhs)
                    if job_name:
                        current_job_display_name = job_name
                elif jkey == "permissions":
                    jrhs_dec = _decode_yaml_quoted_scalar(jrhs)
                    if not jrhs:
                        in_job_permissions = True
                        job_permissions_indent = indent
                    elif jrhs_dec == "write-all":
                        errors.append(f"{label}:{lineno}: forbidden job-level `permissions: write-all`")
                    elif jrhs_dec not in ("read-all", "{}"):
                        errors.append(f"{label}:{lineno}: unsupported job-level permissions value '{jrhs}'")
                elif jkey == "uses":
                    current_job_uses_reusable = True
                    action_ref = _decode_yaml_quoted_scalar(jrhs)
                    _validate_action_ref(action_ref, comment, label, lineno, errors)
                elif jkey == "timeout-minutes":
                    val_str = _decode_yaml_quoted_scalar(jrhs)
                    if val_str.isdigit() and int(val_str) > 0:
                        current_job_has_timeout = True
                    else:
                        errors.append(
                            f"{label}:{lineno}: job '{current_job_id}' timeout-minutes must be a positive integer"
                        )
                elif jkey == "steps":
                    current_job_has_steps = True
                    if jrhs:
                        d = _flow_bracket_delta(jrhs)
                        if d > 0:
                            flow_steps_depth = d
                            flow_steps_buf = [(lineno, jrhs, comment)]
                        else:
                            _validate_flow_step_chunk(jrhs, comment, label, lineno, errors)
                    else:
                        in_steps = True
                        steps_key_indent = indent
            if _is_block_scalar_header(stripped):
                block_scalar_parent_indent = indent
                block_scalar_is_run = False
            continue

        if not in_steps:
            if _is_block_scalar_header(stripped):
                block_scalar_parent_indent = indent
                block_scalar_is_run = False
            continue

        # Inside steps:
        if is_seq_line:
            if step_item_indent is None or indent == step_item_indent:
                _finalize_step()
                step_item_indent = indent
                item_body = stripped[1:].strip()
                if not item_body:
                    continue
                if item_body.startswith("{"):
                    d = _flow_bracket_delta(item_body)
                    if d > 0:
                        flow_steps_depth = d
                        flow_steps_buf = [(lineno, item_body, comment)]
                    else:
                        _validate_flow_step_chunk(item_body, comment, label, lineno, errors)
                    continue
                key_indent = indent + 2
                line_body = item_body
            else:
                if _is_block_scalar_header(stripped):
                    block_scalar_parent_indent = indent
                    block_scalar_is_run = False
                continue
        else:
            key_indent = indent
            line_body = stripped

        # Close step `with:` block if indentation dropped back to step key level
        if step_in_with and key_indent <= step_with_indent:
            step_in_with = False

        skv = _split_workflow_kv(line_body)
        if step_in_with and key_indent > step_with_indent:
            if skv is not None and skv[0] == "persist-credentials":
                if _decode_yaml_quoted_scalar(skv[1]).strip().lower() == "false":
                    step_persist_credentials_false = True
            if _is_block_scalar_header(line_body):
                block_scalar_parent_indent = key_indent
                block_scalar_is_run = False
            continue

        if skv is not None:
            skey, srhs = skv
            if skey == "uses":
                action_ref = _decode_yaml_quoted_scalar(srhs)
                act = _validate_action_ref(action_ref, comment, label, lineno, errors)
                if act is not None:
                    step_uses_action = act
                    step_uses_line = lineno
                continue
            if skey == "run":
                if _BLOCK_SCALAR_HEADER_RE.match(srhs):
                    block_scalar_parent_indent = key_indent
                    block_scalar_is_run = True
                else:
                    if _has_untrusted_run_expr(srhs):
                        errors.append(
                            f"{label}:{lineno}: untrusted GitHub expression interpolation in `run:` command (use env: instead)"
                        )
                    multiline_run_indent = key_indent
                continue
            if skey == "with":
                if not srhs:
                    step_in_with = True
                    step_with_indent = key_indent
                elif srhs.startswith("{"):
                    if _flow_with_has_persist_credentials_false(srhs):
                        step_persist_credentials_false = True
                continue

        if _is_block_scalar_header(line_body):
            block_scalar_parent_indent = key_indent
            block_scalar_is_run = False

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
    has_main_ruleset = False
    for rs_path in json_files:
        label = f".github/rulesets/{rs_path.name}"
        text, err = _read_contained_text(rs_path, root, label)
        if err or text is None:
            errors.append(err or f"{label}: unreadable")
            continue
        _scan_leaks(text, label, errors)
        try:
            data: Any = json.loads(text, object_pairs_hook=_no_dup_object_pairs)
        except ValueError as exc:
            errors.append(f"{label}: invalid JSON ({exc})")
            continue
        if not isinstance(data, dict):
            errors.append(f"{label}: root must be a JSON object")
            continue
        _scan_decoded_json_leaks(data, label, errors)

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

        seen_rule_types: set[str] = set()
        pull_request_params: dict[str, Any] | None = None
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                errors.append(f"{label}: rules[{idx}] must be an object")
                continue
            rtype = rule.get("type")
            if not isinstance(rtype, str) or rtype not in ALLOWED_RULE_TYPES:
                errors.append(f"{label}: rules[{idx}].type invalid ({rtype!r})")
                continue
            if rtype in seen_rule_types:
                errors.append(f"{label}: duplicate rule type '{rtype}' in rules[{idx}]")
            seen_rule_types.add(rtype)
            if rtype == "pull_request":
                params = rule.get("parameters")
                if not isinstance(params, dict):
                    errors.append(f"{label}: rules[{idx}].parameters must be an object")
                else:
                    pull_request_params = params
            elif rtype == "required_status_checks":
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

        # Enforce supply-chain signed-commit and --merge-only policy on default/main branch rulesets.
        targets_main = (
            target == "branch"
            and isinstance(ref_name, dict)
            and isinstance(ref_name.get("include"), list)
            and any(r in ("refs/heads/main", "~DEFAULT_BRANCH") for r in ref_name["include"])
        )
        if targets_main:
            has_main_ruleset = True
            if enforcement != "active":
                errors.append(f"{label}: main branch ruleset must set enforcement='active', got {enforcement!r}")
            exc_list = ref_name.get("exclude", []) if isinstance(ref_name, dict) else []
            if isinstance(exc_list, list):
                for pat in exc_list:
                    if isinstance(pat, str) and (
                        pat in ("refs/heads/main", "~DEFAULT_BRANCH") or any(g in pat for g in ("*", "?", "["))
                    ):
                        errors.append(f"{label}: main branch ruleset must not exclude '{pat}'")
            bypass = data.get("bypass_actors")
            if bypass:
                errors.append(f"{label}: main branch ruleset must not declare bypass_actors")
            for req_rule in ("required_signatures", "non_fast_forward", "deletion", "required_status_checks"):
                if req_rule not in seen_rule_types:
                    errors.append(f"{label}: main branch ruleset must include '{req_rule}' rule")
            if "required_linear_history" in seen_rule_types:
                errors.append(
                    f"{label}: main branch ruleset must not set 'required_linear_history' (conflicts with --merge-only policy)"
                )
            if pull_request_params is None:
                errors.append(f"{label}: main branch ruleset must include 'pull_request' rule enforcing allowed_merge_methods=['merge']")
            else:
                methods = pull_request_params.get("allowed_merge_methods")
                if methods != ["merge"]:
                    errors.append(
                        f"{label}: pull_request.parameters.allowed_merge_methods must be ['merge'] (--merge-only policy), got {methods!r}"
                    )
    if require_rulesets and not has_main_ruleset:
        errors.append(".github/rulesets: must define at least one active ruleset targeting 'refs/heads/main' or '~DEFAULT_BRANCH'")
    return errors


def check_dependabot(root: Path) -> list[str]:
    label = ".github/dependabot.yml"
    text, err = _read_contained_text(root / label, root, label)
    if err or text is None:
        return [err or f"{label}: missing required Dependabot configuration"]
    errors: list[str] = []
    _scan_leaks(text, label, errors)
    try:
        data = _parse_yaml_strict(text, label)
    except _YamlParseError as exc:
        return errors + [str(exc)]
    if not isinstance(data, dict):
        return errors + [f"{label}: root must be a YAML mapping"]
    if data.get("version") != 2:
        errors.append(f"{label}: 'version' must be integer 2")
    updates = data.get("updates")
    if not isinstance(updates, list) or not updates:
        return errors + [f"{label}: 'updates' must be a non-empty list"]
    has_gha_weekly = False
    for idx, entry in enumerate(updates):
        if not isinstance(entry, dict):
            errors.append(f"{label}: updates[{idx}] must be a mapping")
            continue
        eco = entry.get("package-ecosystem")
        directory = entry.get("directory")
        sched = entry.get("schedule")
        if not isinstance(eco, str) or not eco.strip():
            errors.append(f"{label}: updates[{idx}].package-ecosystem must be a non-empty string")
        if not isinstance(directory, str) or not directory.startswith("/"):
            errors.append(f"{label}: updates[{idx}].directory must start with '/'")
        if not isinstance(sched, dict) or sched.get("interval") not in ALLOWED_DEPENDABOT_INTERVALS:
            errors.append(
                f"{label}: updates[{idx}].schedule.interval must be one of {sorted(ALLOWED_DEPENDABOT_INTERVALS)}"
            )
        cooldown = entry.get("cooldown")
        default_days = cooldown.get("default-days") if isinstance(cooldown, dict) else None
        if isinstance(default_days, bool) or not isinstance(default_days, int) or default_days < 7:
            errors.append(
                f"{label}: updates[{idx}].cooldown.default-days must be an integer >= 7 (Zizmor dependabot-cooldown)"
            )
        if eco == "github-actions" and directory == "/" and isinstance(sched, dict) and sched.get("interval") == "weekly":
            has_gha_weekly = True
    if not has_gha_weekly:
        errors.append(f"{label}: must configure weekly 'github-actions' updates for directory '/'")
    return errors


class _YamlParseError(ValueError):
    """Raised when a YAML issue form or config file has invalid syntax."""


def _parse_yaml_scalar(raw: str, lineno: int) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if val[0] == '"':
        if len(val) < 2 or val[-1] != '"':
            raise _YamlParseError(f"line {lineno}: unterminated double-quoted string")
        out: list[str] = []
        i = 1
        end = len(val) - 1
        esc_map = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "t": "\t", "r": "\r", "0": "\0"}
        while i < end:
            ch = val[i]
            if ch == "\\":
                if i + 1 >= end:
                    raise _YamlParseError(f"line {lineno}: trailing escape in double-quoted string")
                nxt = val[i + 1]
                if nxt not in esc_map:
                    raise _YamlParseError(f"line {lineno}: unsupported escape sequence '\\{nxt}' in double-quoted string")
                out.append(esc_map[nxt])
                i += 2
            elif ch == '"':
                raise _YamlParseError(f"line {lineno}: unescaped quote inside double-quoted string")
            else:
                out.append(ch)
                i += 1
        return "".join(out)
    if val[0] == "'":
        if len(val) < 2 or val[-1] != "'":
            raise _YamlParseError(f"line {lineno}: unterminated single-quoted string")
        out = []
        i = 1
        end = len(val) - 1
        while i < end:
            ch = val[i]
            if ch == "'":
                if i + 1 < end and val[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                raise _YamlParseError(f"line {lineno}: unescaped single quote inside single-quoted string")
            out.append(ch)
            i += 1
        return "".join(out)
    if val.startswith("{"):
        raise _YamlParseError(f"line {lineno}: flow mappings are not supported in GitHub issue forms")
    if val.startswith("["):
        if not val.endswith("]"):
            raise _YamlParseError(f"line {lineno}: unterminated flow list")
        inner = val[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        cur: list[str] = []
        in_sq = False
        in_dq = False
        i = 0
        while i < len(inner):
            ch = inner[i]
            if in_sq:
                cur.append(ch)
                if ch == "'":
                    if i + 1 < len(inner) and inner[i + 1] == "'":
                        cur.append("'")
                        i += 2
                        continue
                    in_sq = False
            elif in_dq:
                cur.append(ch)
                if ch == "\\" and i + 1 < len(inner):
                    cur.append(inner[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    in_dq = False
            else:
                if ch == "'":
                    in_sq = True
                    cur.append(ch)
                elif ch == '"':
                    in_dq = True
                    cur.append(ch)
                elif ch in ("[", "]", "{", "}"):
                    raise _YamlParseError(f"line {lineno}: nested flow collection is not supported")
                elif ch == ",":
                    tok = "".join(cur).strip()
                    if not tok:
                        raise _YamlParseError(f"line {lineno}: empty item in flow list")
                    items.append(_parse_yaml_scalar(tok, lineno))
                    cur = []
                else:
                    cur.append(ch)
            i += 1
        if in_sq or in_dq:
            raise _YamlParseError(f"line {lineno}: unterminated quote in flow list")
        tok = "".join(cur).strip()
        if not tok:
            raise _YamlParseError(f"line {lineno}: trailing comma in flow list")
        items.append(_parse_yaml_scalar(tok, lineno))
        return items
    if re.search(r":(?:\s|$)", val):
        raise _YamlParseError(f"line {lineno}: unquoted ':' in plain scalar (quote the string for GitHub YAML compatibility)")
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in _YAML11_BOOL_TRAP:
        raise _YamlParseError(f"line {lineno}: unquoted YAML 1.1 boolean literal {val!r} (use true/false or quote string)")
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?(?:0|[1-9]\d*)", val):
        return int(val)
    if re.fullmatch(r"-?(?:0|[1-9]\d*)\.\d+", val):
        return float(val)
    return val


def _split_yaml_kv(text: str, lineno: int) -> tuple[str, str] | None:
    """Split a YAML mapping entry `key: value` outside quotes, or return None if not a mapping."""
    in_sq = False
    in_dq = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
        elif in_dq:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_dq = False
        else:
            if ch == "'":
                in_sq = True
            elif ch == '"':
                in_dq = True
            elif ch == ":" and (i + 1 == n or text[i + 1].isspace()):
                key = text[:i].strip()
                if not key:
                    raise _YamlParseError(f"line {lineno}: empty mapping key")
                if key[0] in ("'", '"'):
                    key_val = _parse_yaml_scalar(key, lineno)
                    if not isinstance(key_val, str) or not key_val:
                        raise _YamlParseError(f"line {lineno}: invalid quoted mapping key")
                    key = key_val
                return key, text[i + 1 :].strip()
        i += 1
    if in_sq or in_dq:
        raise _YamlParseError(f"line {lineno}: unterminated quote")
    return None


def _parse_yaml_strict(text: str, label: str) -> Any:
    """Strict stdlib YAML subset parser for GitHub Issue Forms and config.yml."""
    raw_lines = text.splitlines()
    n = len(raw_lines)

    def _check_no_leading_tabs(idx: int) -> None:
        raw = raw_lines[idx]
        lead_len = len(raw) - len(raw.lstrip(" \t"))
        if "\t" in raw[:lead_len]:
            raise _YamlParseError(f"{label}:{idx + 1}: tab indentation is invalid in YAML")

    def next_content(idx: int) -> int:
        while idx < n:
            _check_no_leading_tabs(idx)
            code, _ = _split_yaml_comment(raw_lines[idx])
            if code.strip():
                return idx
            idx += 1
        return n

    def line_info(idx: int) -> tuple[int, str, int]:
        _check_no_leading_tabs(idx)
        code, _ = _split_yaml_comment(raw_lines[idx])
        stripped = code.strip()
        indent = len(code) - len(code.lstrip(" "))
        return indent, stripped, idx + 1

    def parse_block_scalar(idx: int, parent_indent: int, header: str) -> tuple[str, int]:
        m_hdr = _BLOCK_SCALAR_HEADER_RE.match(header)
        if not m_hdr:
            raise _YamlParseError(f"{label}:{idx}: invalid block scalar header {header!r}")
        style = m_hdr.group(1)
        chomp = m_hdr.group(2) or m_hdr.group(5) or ""
        ind_digit = m_hdr.group(3) or m_hdr.group(4) or ""
        explicit_indent = (parent_indent + int(ind_digit)) if ind_digit else None
        collected: list[tuple[int | None, str]] = []
        block_indent: int | None = explicit_indent
        i = idx
        while i < n:
            raw = raw_lines[i]
            if not raw.strip():
                collected.append((None, ""))
                i += 1
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            elif ind < block_indent:
                raise _YamlParseError(f"{label}:{i + 1}: invalid dedent inside block scalar")
            collected.append((ind, raw[block_indent:]))
            i += 1
        trailing_blanks = 0
        while collected and collected[-1][0] is None:
            collected.pop()
            trailing_blanks += 1
        if style == "|":
            body = "\n".join(text_part for _, text_part in collected)
        else:
            parts: list[str] = []
            for ind, text_part in collected:
                if ind is None:
                    parts.append("\n")
                elif parts and not parts[-1].endswith("\n"):
                    parts.append(" " + text_part)
                else:
                    parts.append(text_part)
            body = "".join(parts)
        if chomp == "-":
            return body, i
        if chomp == "+":
            return body + ("\n" * (trailing_blanks + (1 if collected else 0))), i
        return (body + "\n") if collected else "", i

    def parse_node(idx: int, expected_indent: int) -> tuple[Any, int]:
        idx = next_content(idx)
        if idx >= n:
            raise _YamlParseError(f"{label}: unexpected end of YAML document")
        indent, stripped, lineno = line_info(idx)
        if indent != expected_indent:
            raise _YamlParseError(f"{label}:{lineno}: unexpected indentation {indent} (expected {expected_indent})")
        if stripped == "-" or stripped.startswith("- "):
            return parse_seq(idx, expected_indent)
        return parse_map(idx, expected_indent)

    def parse_seq(idx: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        i = idx
        while True:
            i = next_content(i)
            if i >= n:
                break
            indent, stripped, lineno = line_info(i)
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise _YamlParseError(f"{label}:{lineno}: unexpected indentation in sequence")
            if not (stripped == "-" or stripped.startswith("- ")):
                break
            after_dash = stripped[1:]
            lead_after_dash = len(after_dash) - len(after_dash.lstrip(" "))
            rest = after_dash.strip()
            if not rest:
                nxt = next_content(i + 1)
                if nxt >= n:
                    items.append(None)
                    i = nxt
                    continue
                nxt_ind, _, _ = line_info(nxt)
                if nxt_ind <= seq_indent:
                    items.append(None)
                    i = nxt
                    continue
                val, i = parse_node(nxt, nxt_ind)
                items.append(val)
                continue
            kv = _split_yaml_kv(rest, lineno)
            if kv is not None:
                item_indent = seq_indent + 1 + lead_after_dash
                item_map, i = parse_map_entry(i, item_indent, kv[0], kv[1], lineno, {})
                while True:
                    i = next_content(i)
                    if i >= n:
                        break
                    c_ind, c_str, c_ln = line_info(i)
                    if c_ind < item_indent:
                        break
                    if c_ind > item_indent:
                        raise _YamlParseError(f"{label}:{c_ln}: unexpected indentation in sequence mapping item")
                    c_kv = _split_yaml_kv(c_str, c_ln)
                    if c_kv is None:
                        raise _YamlParseError(f"{label}:{c_ln}: expected mapping entry inside sequence item")
                    item_map, i = parse_map_entry(i, item_indent, c_kv[0], c_kv[1], c_ln, item_map)
                items.append(item_map)
            else:
                if _BLOCK_SCALAR_HEADER_RE.match(rest):
                    val, i = parse_block_scalar(i + 1, seq_indent, rest)
                    items.append(val)
                else:
                    items.append(_parse_yaml_scalar(rest, lineno))
                    i += 1
        return items, i

    def parse_map_entry(
        idx: int,
        map_indent: int,
        key: str,
        rhs: str,
        lineno: int,
        mapping: dict[str, Any],
    ) -> tuple[dict[str, Any], int]:
        if key in mapping:
            raise _YamlParseError(f"{label}:{lineno}: duplicate mapping key {key!r}")
        if _BLOCK_SCALAR_HEADER_RE.match(rhs):
            val, nxt = parse_block_scalar(idx + 1, map_indent, rhs)
            mapping[key] = val
            return mapping, nxt
        if rhs:
            mapping[key] = _parse_yaml_scalar(rhs, lineno)
            return mapping, idx + 1
        nxt = next_content(idx + 1)
        if nxt >= n:
            mapping[key] = None
            return mapping, nxt
        nxt_ind, nxt_str, _ = line_info(nxt)
        if nxt_ind < map_indent or (nxt_ind == map_indent and not (nxt_str == "-" or nxt_str.startswith("- "))):
            mapping[key] = None
            return mapping, nxt
        val, after = parse_node(nxt, nxt_ind)
        mapping[key] = val
        return mapping, after

    def parse_map(idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        i = idx
        while True:
            i = next_content(i)
            if i >= n:
                break
            indent, stripped, lineno = line_info(i)
            if indent < map_indent:
                break
            if indent > map_indent:
                raise _YamlParseError(f"{label}:{lineno}: unexpected indentation in mapping")
            if stripped == "-" or stripped.startswith("- "):
                raise _YamlParseError(f"{label}:{lineno}: unexpected sequence item inside mapping")
            kv = _split_yaml_kv(stripped, lineno)
            if kv is None:
                raise _YamlParseError(f"{label}:{lineno}: invalid mapping line {stripped!r}")
            mapping, i = parse_map_entry(i, map_indent, kv[0], kv[1], lineno, mapping)
        return mapping, i

    start = next_content(0)
    if start >= n:
        raise _YamlParseError(f"{label}: empty YAML document")
    start_ind, start_str, start_ln = line_info(start)
    if start_ind == 0 and start_str == "---":
        start = next_content(start + 1)
        if start >= n:
            raise _YamlParseError(f"{label}: empty YAML document after '---'")
        start_ind, start_str, start_ln = line_info(start)
    if start_ind != 0:
        raise _YamlParseError(f"{label}:{start_ln}: top-level YAML must start at column 0")
    doc, end_idx = parse_node(start, 0)
    rem = next_content(end_idx)
    if rem < n:
        _, _, rem_ln = line_info(rem)
        raise _YamlParseError(f"{label}:{rem_ln}: unexpected trailing content in YAML document")
    return doc


def _scan_joined_chaos_names(text: str, label: str, errors: list[str]) -> None:
    seen: set[str] = set()
    for m in _JOINED_CHAOS_PRODUCT_RE.finditer(text):
        bad = m.group(0)
        if bad not in seen:
            seen.add(bad)
            errors.append(f"{label}: non-canonical joined Chaos product name {bad!r} (use Space-Separated Title Case)")


def validate_issue_config(text: str, label: str) -> list[str]:
    errors: list[str] = []
    _scan_leaks(text, label, errors)
    _scan_joined_chaos_names(text, label, errors)
    try:
        data = _parse_yaml_strict(text, label)
    except _YamlParseError as exc:
        return errors + [str(exc)]
    if not isinstance(data, dict):
        return errors + [f"{label}: root must be a YAML mapping"]
    unknown = sorted(set(data.keys()) - _ISSUE_CONFIG_KEYS)
    if unknown:
        errors.append(f"{label}: unsupported config.yml top-level keys {unknown}")
    if "blank_issues_enabled" in data and not isinstance(data["blank_issues_enabled"], bool):
        errors.append(f"{label}: 'blank_issues_enabled' must be a boolean")
    links = data.get("contact_links")
    if not isinstance(links, list) or not links:
        errors.append(f"{label}: 'contact_links' must be a non-empty list")
        return errors
    has_docs = False
    has_security = False
    for idx, link in enumerate(links):
        if not isinstance(link, dict):
            errors.append(f"{label}: contact_links[{idx}] must be a mapping")
            continue
        extra_keys = sorted(set(link.keys()) - _CONTACT_LINK_KEYS)
        if extra_keys:
            errors.append(f"{label}: contact_links[{idx}] has unsupported keys {extra_keys}")
        for req in ("name", "url", "about"):
            val = link.get(req)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{label}: contact_links[{idx}].{req} must be a non-empty string")
        url = link.get("url")
        if isinstance(url, str):
            parsed = urllib.parse.urlsplit(url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme != "https" or not host:
                errors.append(f"{label}: contact_links[{idx}].url must use https://")
            else:
                if host == "docs.automatest.org":
                    has_docs = True
                if host == "github.com" and parsed.path == "/AutomatestHQ/.github/blob/main/SECURITY.md":
                    has_security = True
    if not has_docs:
        errors.append(f"{label}: contact_links must include a link to docs.automatest.org")
    if not has_security:
        errors.append(f"{label}: contact_links must include a link to SECURITY.md")
    return errors


def validate_issue_form(text: str, label: str) -> list[str]:
    errors: list[str] = []
    _scan_leaks(text, label, errors)
    _scan_joined_chaos_names(text, label, errors)
    try:
        data = _parse_yaml_strict(text, label)
    except _YamlParseError as exc:
        return errors + [str(exc)]
    if not isinstance(data, dict):
        return errors + [f"{label}: root must be a YAML mapping"]

    unknown_top = sorted(set(data.keys()) - _ISSUE_FORM_TOP_KEYS)
    if unknown_top:
        errors.append(f"{label}: unsupported GitHub Issue Form top-level keys {unknown_top}")

    for req_str in ("name", "description"):
        val = data.get(req_str)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{label}: missing or empty required string '{req_str}'")

    if "title" in data and (not isinstance(data["title"], str) or not data["title"].strip()):
        errors.append(f"{label}: 'title' must be a non-empty string when provided")

    if "type" in data and (not isinstance(data["type"], str) or not data["type"].strip()):
        errors.append(f"{label}: 'type' must be a non-empty string when provided")

    for str_or_list_key in ("labels", "assignees", "projects"):
        if str_or_list_key in data:
            val = data[str_or_list_key]
            if isinstance(val, str):
                if not val.strip():
                    errors.append(f"{label}: '{str_or_list_key}' string must be non-empty")
            elif isinstance(val, list):
                if not val or not all(isinstance(x, str) and x.strip() for x in val):
                    errors.append(f"{label}: '{str_or_list_key}' list must contain non-empty strings")
            else:
                errors.append(f"{label}: '{str_or_list_key}' must be a string or list of strings")

    body = data.get("body")
    if not isinstance(body, list) or not body:
        return errors + [f"{label}: 'body' must be a non-empty list of form elements"]

    seen_ids: set[str] = set()
    fields_by_id: dict[str, dict[str, Any]] = {}
    for idx, elem in enumerate(body):
        if not isinstance(elem, dict):
            errors.append(f"{label}: body[{idx}] must be a mapping")
            continue
        extra_e = sorted(set(elem.keys()) - _ISSUE_FORM_ELEM_KEYS)
        if extra_e:
            errors.append(f"{label}: body[{idx}] has unsupported keys {extra_e}")
        etype = elem.get("type")
        if not isinstance(etype, str) or etype not in _ISSUE_FORM_ATTR_KEYS:
            errors.append(f"{label}: body[{idx}].type invalid ({etype!r})")
            continue

        attrs = elem.get("attributes")
        if not isinstance(attrs, dict):
            errors.append(f"{label}: body[{idx}].attributes must be a mapping")
            continue
        extra_a = sorted(set(attrs.keys()) - _ISSUE_FORM_ATTR_KEYS[etype])
        if extra_a:
            errors.append(f"{label}: body[{idx}].attributes has unsupported keys for {etype!r}: {extra_a}")

        eid = elem.get("id")
        if etype == "markdown":
            if eid is not None:
                errors.append(f"{label}: body[{idx}] markdown element must not declare 'id'")
        else:
            if not isinstance(eid, str) or not _ISSUE_FORM_ID_RE.match(eid):
                errors.append(f"{label}: body[{idx}] ({etype}) requires valid alphanumeric/underscore/dash 'id'")
            elif eid in seen_ids:
                errors.append(f"{label}: duplicate form element id {eid!r}")
            else:
                seen_ids.add(eid)
                fields_by_id[eid] = elem

        vals = elem.get("validations")
        if vals is not None:
            if etype in ("markdown", "checkboxes"):
                errors.append(f"{label}: body[{idx}] ({etype}) must not declare 'validations'")
            elif not isinstance(vals, dict):
                errors.append(f"{label}: body[{idx}].validations must be a mapping")
            else:
                bad_v = sorted(set(vals.keys()) - {"required"})
                if bad_v:
                    errors.append(f"{label}: body[{idx}].validations has unsupported keys {bad_v}")
                if "required" in vals and not isinstance(vals["required"], bool):
                    errors.append(f"{label}: body[{idx}].validations.required must be a boolean")

        if etype == "markdown":
            if not isinstance(attrs.get("value"), str) or not attrs["value"].strip():
                errors.append(f"{label}: body[{idx}] markdown element requires non-empty attributes.value")
        else:
            if not isinstance(attrs.get("label"), str) or not attrs["label"].strip():
                errors.append(f"{label}: body[{idx}] ({etype}) requires non-empty attributes.label")
            for opt_str in ("description", "placeholder", "value", "render"):
                if opt_str in attrs and not isinstance(attrs[opt_str], str):
                    errors.append(f"{label}: body[{idx}].attributes.{opt_str} must be a string")
            if etype == "dropdown":
                opts = attrs.get("options")
                if not isinstance(opts, list) or len(opts) < 2 or not all(isinstance(o, str) and o.strip() for o in opts):
                    errors.append(f"{label}: body[{idx}] dropdown requires attributes.options with at least 2 non-empty strings")
                elif len(set(opts)) != len(opts):
                    errors.append(f"{label}: body[{idx}] dropdown has duplicate options")
                if "multiple" in attrs and not isinstance(attrs["multiple"], bool):
                    errors.append(f"{label}: body[{idx}] dropdown attributes.multiple must be a boolean")
                if "default" in attrs:
                    dval = attrs["default"]
                    if isinstance(dval, bool) or not isinstance(dval, int) or not isinstance(opts, list) or dval < 0 or dval >= len(opts):
                        errors.append(f"{label}: body[{idx}] dropdown attributes.default out of range")
            elif etype == "checkboxes":
                opts = attrs.get("options")
                if not isinstance(opts, list) or not opts:
                    errors.append(f"{label}: body[{idx}] checkboxes requires non-empty attributes.options list")
                else:
                    for cidx, copt in enumerate(opts):
                        if not isinstance(copt, dict):
                            errors.append(f"{label}: body[{idx}].attributes.options[{cidx}] must be a mapping")
                            continue
                        extra_c = sorted(set(copt.keys()) - {"label", "required"})
                        if extra_c:
                            errors.append(f"{label}: body[{idx}].attributes.options[{cidx}] unsupported keys {extra_c}")
                        if not isinstance(copt.get("label"), str) or not copt["label"].strip():
                            errors.append(f"{label}: body[{idx}].attributes.options[{cidx}] requires non-empty label")
                        if "required" in copt and not isinstance(copt["required"], bool):
                            errors.append(f"{label}: body[{idx}].attributes.options[{cidx}].required must be a boolean")

    # Org-wide Caliber v2.1 & Anti-Contract-Theater field contract.
    prod_field = fields_by_id.get("product")
    if not prod_field or prod_field.get("type") != "dropdown":
        errors.append(f"{label}: missing required 'product' dropdown with canonical Space-Separated Title Case product names")
    else:
        prod_opts = prod_field.get("attributes", {}).get("options", [])
        if isinstance(prod_opts, list):
            for pname in CANONICAL_CALIBER_PRODUCT_NAMES:
                if pname not in prod_opts:
                    errors.append(f"{label}: product dropdown missing canonical product name {pname!r}")
        if not (isinstance(prod_field.get("validations"), dict) and prod_field["validations"].get("required") is True):
            errors.append(f"{label}: 'product' dropdown must set validations.required: true")

    targets_field = fields_by_id.get("file_targets")
    if not targets_field or not (isinstance(targets_field.get("validations"), dict) and targets_field["validations"].get("required") is True):
        errors.append(f"{label}: missing required 'file_targets' field capturing exact files/surfaces")

    caliber_field = fields_by_id.get("caliber_surface") or fields_by_id.get("caliber_requirements")
    if not caliber_field or not (isinstance(caliber_field.get("validations"), dict) and caliber_field["validations"].get("required") is True):
        errors.append(f"{label}: missing required Caliber v2.1 field ('caliber_surface' or 'caliber_requirements')")
    elif "caliber v2.1" not in json.dumps(caliber_field).lower():
        errors.append(f"{label}: Caliber field must explicitly reference 'Caliber v2.1'")

    e2e_field = fields_by_id.get("e2e_acceptance") or fields_by_id.get("expected_actual")
    if not e2e_field or not (isinstance(e2e_field.get("validations"), dict) and e2e_field["validations"].get("required") is True):
        errors.append(f"{label}: missing required real E2E acceptance/regression field ('e2e_acceptance' or 'expected_actual')")
    elif "e2e" not in json.dumps(e2e_field).lower():
        errors.append(f"{label}: real E2E field must explicitly reference 'E2E'")

    return errors


def validate_pr_template(text: str, label: str = ".github/PULL_REQUEST_TEMPLATE.md") -> list[str]:
    errors: list[str] = []
    _scan_leaks(text, label, errors)
    _scan_joined_chaos_names(text, label, errors)
    visible = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    low = visible.lower()
    if "anti-contract-theater" not in low or "e2e" not in low:
        errors.append(f"{label}: must include anti-contract-theater & E2E verification checklist")
    if "no secrets" not in low:
        errors.append(f"{label}: must include a no-secrets hygiene check")
    if "--merge" not in low:
        errors.append(f"{label}: must include `--merge` compatibility verification")
    if "closing verb" not in low or ("unrelated" not in low and "non-closing" not in low):
        errors.append(f"{label}: must guard against accidental closing verbs near unrelated/non-closing issues")
    if "caliber v2.1" not in low:
        errors.append(f"{label}: must include Caliber v2.1 compliance verification")
    for pname in CANONICAL_CALIBER_PRODUCT_NAMES:
        if pname not in visible:
            errors.append(f"{label}: must list canonical Space-Separated Title Case product name {pname!r}")
    return errors


def check_community_health(root: Path, required_files: tuple[str, ...] = REQUIRED_COMMUNITY_HEALTH_FILES) -> list[str]:
    errors: list[str] = []
    checked_templates: set[str] = set()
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
            errors.extend(validate_pr_template(text, rel))
        elif rel == ".github/ISSUE_TEMPLATE/config.yml":
            checked_templates.add(rel)
            errors.extend(validate_issue_config(text, rel))
        elif rel.startswith(".github/ISSUE_TEMPLATE/") and rel.endswith((".yml", ".yaml")):
            checked_templates.add(rel)
            errors.extend(validate_issue_form(text, rel))

    # Also validate any additional YAML files present in .github/ISSUE_TEMPLATE/ (fail closed on unvalidated forms).
    tpl_dir = root / ".github" / "ISSUE_TEMPLATE"
    if not _has_parent_symlink(tpl_dir, root) and tpl_dir.is_dir():
        for extra in sorted(tpl_dir.iterdir(), key=lambda p: p.name):
            rel = f".github/ISSUE_TEMPLATE/{extra.name}"
            if rel in checked_templates:
                continue
            if extra.is_symlink():
                errors.append(f"{rel}: symlink is not allowed")
                continue
            if extra.suffix.lower() in {".yml", ".yaml"}:
                text, err = _read_contained_text(extra, root, rel)
                if err or text is None:
                    errors.append(err or f"{rel}: unreadable")
                    continue
                errors.extend(validate_issue_form(text, rel))
            elif extra.suffix.lower() == ".md":
                errors.append(f"{rel}: legacy Markdown issue template forbidden (use structured GitHub YAML Issue Forms)")
    return errors


def check_repo(root: Path) -> list[str]:
    root = root.resolve()
    workflow_contexts, wf_errs = check_workflows(root)
    rs_errs = check_rulesets(root, workflow_contexts, require_rulesets=True)
    dep_errs = check_dependabot(root)
    ch_errs = check_community_health(root)
    return wf_errs + rs_errs + dep_errs + ch_errs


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
