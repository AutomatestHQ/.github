#!/usr/bin/env python3
"""Validate AutomatestHQ/.github cross-org catalog, Caliber v2.1 parity, rulesets, and privacy firewall."""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

EXPECTED_SCHEMA = "automatest-org-catalog/v1"
EXPECTED_VERSION = "1.0.0"
EXPECTED_CALIBER_SPEC = "2.1"

CATALOG_ROOT_KEYS = frozenset({
    "schema",
    "version",
    "caliberSpec",
    "organization",
    "caliberV21",
    "governanceParity",
    "products",
})
ORG_KEYS = frozenset({
    "primaryOrg",
    "redirectOrg",
    "parentBrand",
    "website",
    "docsBase",
    "contactEmail",
    "sharedGovernanceRepos",
    "redirectContinuity",
})
REDIRECT_CONTINUITY_KEYS = frozenset({
    "legacyOrg",
    "legacyOrgUrl",
    "legacyDocsHost",
    "canonicalDocsHost",
    "legacyMavenGroupId",
})
CALIBER_KEYS = frozenset({
    "obsidianCanvas",
    "lightCanvas",
    "inkDark",
    "inkLight",
    "wcagNonTextSlate",
    "borderDark",
    "borderLight",
    "bannedLegacyHexCount",
    "typography",
    "colorPartitions",
})
TYPOGRAPHY_KEYS = frozenset({"display", "body", "uiFallback", "mono"})
PARTITION_KEYS = frozenset({"primary", "secondary", "accent", "forbidden"})
GOVERNANCE_PARITY_KEYS = frozenset({
    "defaultBranch",
    "mergePolicy",
    "pinnedNodeRuntime",
    "ruleset",
    "privacyFirewall",
})
RULESET_SPEC_KEYS = frozenset({
    "file",
    "requiredSignatures",
    "allowedMergeMethods",
    "requireNonFastForward",
    "requireDeletionProtection",
    "requiredStatusChecks",
})
PRIVACY_FIREWALL_KEYS = frozenset({"excludePrivateRepos", "excludedRepoPatterns"})
ALLOWED_EXCLUDED_REPO_PATTERNS = frozenset({
    "hrsd-*",
    "automatest-brain",
    "omg-brain",
    "automatest-selenium-webdriver-course",
    "chaos-hub",
})
PRODUCT_KEYS = frozenset({
    "id",
    "displayName",
    "category",
    "colorPartition",
    "publicRepo",
    "repo",
    "repoUrl",
    "docsUrl",
    "extraUrls",
    "lockupLight",
    "lockupDark",
    "heroLight",
    "heroDark",
    "showInOrgProfile",
    "showInShaftRedirect",
})
ALLOWED_CATEGORIES = frozenset({
    "open-source-product",
    "ecosystem-brand",
    "parent-brand",
    "curriculum-reference",
})

REQUIRED_CANONICAL_PRODUCTS: tuple[str, ...] = (
    "SHAFT Engine",
    "Chaos Engine",
    "Chaos Control",
    "Chaos Terminal",
    "Chaos Cut",
    "Chaos VR",
    "Chaos Hub",
)

# 33 canonical banned legacy hexes (kept in sync with check_brand_assets.py).
BANNED_LEGACY_HEXES = frozenset({
    "#06080D", "#10141C", "#161C28", "#F2F7FF", "#FF3B4D", "#2F7DFF", "#61D4FF", "#1B5FD6",
    "#0A6FBF", "#0060A8", "#006EC0", "#0162AB", "#00E5FF", "#474747", "#484848", "#083344",
    "#06B6D4", "#0B1220", "#07111F", "#102A31", "#00263F", "#AF0505", "#FFB547", "#FFC46B",
    "#7FD8C4", "#4CC2FF", "#8CC8FF", "#7CC4FA", "#F5FDFF", "#DFF5F4", "#0EA5E9", "#14B8A6",
    "#E11D48",
})

_HEX_COLOR_RE = re.compile(r"^#[0-9A-F]{6}$")
_HEX_ANY_RE = re.compile(r"#([0-9a-fA-F]{6})(?![0-9a-fA-F])")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_JOINED_PRODUCT_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:Chaos(?:Control|Terminal|VR|Hub|Engine|Cut)|ShaftEngine)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_AUTOMA_TEST_RE = re.compile(r"automa-test", re.IGNORECASE)
_PUBLIC_ORG_REPO_URL_RE = re.compile(
    r"(?:https?:)?//(?:www\.)?(?:github\.com|raw\.githubusercontent\.com)(?::\d+)?/+AutomatestHQ/+([A-Za-z0-9_.-]+)(?=$|[/?#\"'<>\s)\]])",
    re.IGNORECASE,
)

# Privacy firewall: strictly exclude client workspaces (hrsd-*) and private internal repos/paths.
PRIVACY_FIREWALL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("client hrsd-* repository/identifier", re.compile(r"(?<![a-z0-9])hrsd(?:[-_a-z0-9]*)", re.IGNORECASE)),
    ("private automatest-brain repo URL", re.compile(r"(?:github\.com|raw\.githubusercontent\.com|api\.github\.com)(?::\d+)?[^\s\"'<>)]*automatest-brain\b", re.IGNORECASE)),
    ("private omg-brain repo URL", re.compile(r"(?:github\.com|raw\.githubusercontent\.com|api\.github\.com)(?::\d+)?[^\s\"'<>)]*omg-brain\b", re.IGNORECASE)),
    ("private course repo URL", re.compile(r"(?:github\.com|raw\.githubusercontent\.com|api\.github\.com)(?::\d+)?[^\s\"'<>)]*automatest-selenium-webdriver-course\b", re.IGNORECASE)),
    ("private chaos-hub repo URL", re.compile(r"(?:raw\.githubusercontent\.com(?::\d+)?/+|api\.github\.com(?::\d+)?/+repos/+|(?:www\.)?github\.com(?::\d+)?[:/]+)AutomatestHQ/+chaos-hub(?![a-zA-Z0-9_-])", re.IGNORECASE)),
    ("local home path", re.compile(r"(?:^|[\s'\"(=>])(?:/home/[A-Za-z0-9_.-]+|/Users/[A-Za-z0-9_.-]+)(?:/|\b)")),
    ("Windows user path", re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9_.-]+")),
    ("private holdout marker", re.compile(r"\b(?:ChaosGauge-private|gauge-holdouts|opaque_receipt\.json)\b")),
)

CDN_PREFIX = "https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/"


def _matches_parent_hero_url(readme_text: str, asset_rel: str, frag: str) -> bool:
    if f"{CDN_PREFIX}{asset_rel}{frag}" in readme_text:
        return True
    fname = asset_rel.rsplit("/", 1)[-1]
    pinned_re = re.compile(
        rf"https://raw\.githubusercontent\.com/AutomatestHQ/\.github/[0-9a-f]{{40}}/profile/assets/heroes/automatest-hq-dot-github/{re.escape(fname)}{re.escape(frag)}(?=[\"'\s<>)]|$)"
    )
    return bool(pinned_re.search(readme_text))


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


def _no_dup_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _decode_url_variants(text: str) -> list[str]:
    variants = [text]
    cur = text
    for _ in range(4):
        nxt = urllib.parse.unquote(html.unescape(cur))
        if nxt == cur:
            break
        variants.append(nxt)
        cur = nxt
    return variants


def scan_privacy_firewall(text: str, label: str) -> list[str]:
    """Fail closed on any private/client string, legacy AUTOMA-TEST brand, or joined product name."""
    errors: list[str] = []
    seen: set[str] = set()
    for variant in _decode_url_variants(text):
        for desc, pat in PRIVACY_FIREWALL_PATTERNS:
            if pat.search(variant):
                msg = f"{label}: privacy firewall violation ({desc})"
                if msg not in seen:
                    seen.add(msg)
                    errors.append(msg)
        if _AUTOMA_TEST_RE.search(variant):
            msg = f"{label}: forbidden legacy AUTOMA-TEST brand string"
            if msg not in seen:
                seen.add(msg)
                errors.append(msg)
        for m in _JOINED_PRODUCT_RE.finditer(variant):
            bad = m.group(0)
            msg = f"{label}: non-canonical joined product name {bad!r} (use Space-Separated Title Case)"
            if msg not in seen:
                seen.add(msg)
                errors.append(msg)
    return errors


def _scan_decoded_json(node: Any, path: tuple[str, ...], label: str, errors: list[str]) -> None:
    """Recursively scan decoded JSON keys & string values (defeats \\uXXXX and percent escapes)."""
    if path == ("governanceParity", "privacyFirewall", "excludedRepoPatterns"):
        return
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str):
                errors.extend(scan_privacy_firewall(k, f"{label} key {'.'.join((*path, k))}"))
                for m in _HEX_ANY_RE.finditer(k):
                    hx = f"#{m.group(1).upper()}"
                    if hx in BANNED_LEGACY_HEXES:
                        errors.append(f"{label}: key contains banned legacy hex {hx}")
            _scan_decoded_json(v, (*path, str(k)), label, errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _scan_decoded_json(item, (*path, f"[{idx}]"), label, errors)
    elif isinstance(node, str):
        field_label = f"{label} ({'.'.join(path)})" if path else label
        errors.extend(scan_privacy_firewall(node, field_label))
        for m in _HEX_ANY_RE.finditer(node):
            hx = f"#{m.group(1).upper()}"
            if hx in BANNED_LEGACY_HEXES:
                errors.append(f"{field_label}: contains banned legacy hex {hx}")


def _check_exact_keys(obj: dict[str, Any], expected: frozenset[str], label: str, errors: list[str]) -> None:
    unknown = sorted(set(obj.keys()) - expected)
    missing = sorted(expected - set(obj.keys()))
    if unknown:
        errors.append(f"{label}: unknown keys {unknown}")
    if missing:
        errors.append(f"{label}: missing keys {missing}")


def _validate_https_url(val: Any, label: str, errors: list[str]) -> None:
    if not isinstance(val, str) or not val.strip():
        errors.append(f"{label}: must be a non-empty HTTPS URL")
        return
    if _CTRL_CHAR_RE.search(val) or any(ch.isspace() for ch in val):
        errors.append(f"{label}: URL contains whitespace or control characters ({val!r})")
        return
    parsed = urllib.parse.urlsplit(val)
    if parsed.scheme != "https" or not parsed.hostname:
        errors.append(f"{label}: must use https:// with valid hostname ({val!r})")
        return
    if parsed.username is not None or parsed.password is not None:
        errors.append(f"{label}: userinfo credentials forbidden in URL ({val!r})")
    try:
        explicit_port = parsed.port
    except ValueError:
        errors.append(f"{label}: invalid port in URL ({val!r})")
    else:
        if explicit_port is not None and explicit_port != 443:
            errors.append(f"{label}: non-default HTTPS port {explicit_port} forbidden ({val!r})")


def _validate_hex(val: Any, label: str, errors: list[str]) -> None:
    if not isinstance(val, str) or not _HEX_COLOR_RE.match(val):
        errors.append(f"{label}: must be uppercase #RRGGBB hex, got {val!r}")
        return
    if val in BANNED_LEGACY_HEXES:
        errors.append(f"{label}: uses banned Caliber legacy hex {val}")


def _validate_safe_asset_rel(rel: str, label: str, errors: list[str]) -> bool:
    if not rel or rel.startswith("/") or "\\" in rel or "//" in rel or "%" in rel or "\x00" in rel:
        errors.append(f"{label}: non-canonical or traversal asset path {rel!r}")
        return False
    segs = rel.split("/")
    if "." in segs or ".." in segs:
        errors.append(f"{label}: path traversal segment in asset path {rel!r}")
        return False
    return True


def validate_catalog(root: Path) -> tuple[dict[str, Any] | None, list[str]]:
    errors: list[str] = []
    catalog_path = root / "profile" / "catalog.json"
    text, err = _read_contained_text(catalog_path, root, "profile/catalog.json")
    if err or text is None:
        return None, [err or "profile/catalog.json: unreadable"]

    try:
        data = json.loads(text, object_pairs_hook=_no_dup_object_pairs)
    except ValueError as exc:
        return None, [f"profile/catalog.json: invalid JSON ({exc})"]
    if not isinstance(data, dict):
        return None, ["profile/catalog.json: root must be a JSON object"]

    # Recursively scan all decoded JSON values & keys (defeats raw regex bypasses and \uXXXX escapes).
    _scan_decoded_json(data, (), "profile/catalog.json", errors)

    _check_exact_keys(data, CATALOG_ROOT_KEYS, "profile/catalog.json", errors)

    if data.get("schema") != EXPECTED_SCHEMA:
        errors.append(f"profile/catalog.json: schema {data.get('schema')!r} != {EXPECTED_SCHEMA!r}")
    if data.get("version") != EXPECTED_VERSION:
        errors.append(f"profile/catalog.json: version {data.get('version')!r} != {EXPECTED_VERSION!r}")
    if data.get("caliberSpec") != EXPECTED_CALIBER_SPEC:
        errors.append(f"profile/catalog.json: caliberSpec {data.get('caliberSpec')!r} != {EXPECTED_CALIBER_SPEC!r}")

    org = data.get("organization")
    if not isinstance(org, dict):
        errors.append("profile/catalog.json: 'organization' must be an object")
    else:
        _check_exact_keys(org, ORG_KEYS, "profile/catalog.json: organization", errors)
        if org.get("primaryOrg") != "AutomatestHQ":
            errors.append("profile/catalog.json: organization.primaryOrg must be 'AutomatestHQ'")
        if org.get("redirectOrg") != "ShaftHQ":
            errors.append("profile/catalog.json: organization.redirectOrg must be 'ShaftHQ'")
        shared = org.get("sharedGovernanceRepos")
        if not isinstance(shared, list) or "AutomatestHQ/.github" not in shared or "ShaftHQ/.github" not in shared:
            errors.append("profile/catalog.json: organization.sharedGovernanceRepos must include AutomatestHQ/.github and ShaftHQ/.github")
        _validate_https_url(org.get("website"), "profile/catalog.json: organization.website", errors)
        _validate_https_url(org.get("docsBase"), "profile/catalog.json: organization.docsBase", errors)
        rc = org.get("redirectContinuity")
        if not isinstance(rc, dict):
            errors.append("profile/catalog.json: organization.redirectContinuity must be an object")
        else:
            _check_exact_keys(rc, REDIRECT_CONTINUITY_KEYS, "profile/catalog.json: organization.redirectContinuity", errors)
            _validate_https_url(rc.get("legacyOrgUrl"), "profile/catalog.json: organization.redirectContinuity.legacyOrgUrl", errors)

    caliber = data.get("caliberV21")
    partitions: dict[str, Any] = {}
    if not isinstance(caliber, dict):
        errors.append("profile/catalog.json: 'caliberV21' must be an object")
    else:
        _check_exact_keys(caliber, CALIBER_KEYS, "profile/catalog.json: caliberV21", errors)
        if caliber.get("obsidianCanvas") != "#0F172A":
            errors.append("profile/catalog.json: caliberV21.obsidianCanvas must be '#0F172A'")
        if caliber.get("wcagNonTextSlate") != "#64748B":
            errors.append("profile/catalog.json: caliberV21.wcagNonTextSlate must be '#64748B'")
        if caliber.get("bannedLegacyHexCount") != len(BANNED_LEGACY_HEXES):
            errors.append(f"profile/catalog.json: caliberV21.bannedLegacyHexCount must be {len(BANNED_LEGACY_HEXES)}")
        for tok_key in ("obsidianCanvas", "lightCanvas", "inkDark", "inkLight", "wcagNonTextSlate", "borderDark", "borderLight"):
            _validate_hex(caliber.get(tok_key), f"profile/catalog.json: caliberV21.{tok_key}", errors)
        typo = caliber.get("typography")
        if not isinstance(typo, dict):
            errors.append("profile/catalog.json: caliberV21.typography must be an object")
        else:
            _check_exact_keys(typo, TYPOGRAPHY_KEYS, "profile/catalog.json: caliberV21.typography", errors)
        parts = caliber.get("colorPartitions")
        if not isinstance(parts, dict) or not parts:
            errors.append("profile/catalog.json: caliberV21.colorPartitions must be a non-empty object")
        else:
            partitions = parts
            for pname, pval in parts.items():
                if not isinstance(pval, dict):
                    errors.append(f"profile/catalog.json: colorPartitions.{pname} must be an object")
                    continue
                _check_exact_keys(pval, PARTITION_KEYS, f"profile/catalog.json: colorPartitions.{pname}", errors)
                for ck in ("primary", "secondary", "accent"):
                    _validate_hex(pval.get(ck), f"profile/catalog.json: colorPartitions.{pname}.{ck}", errors)
                forb = pval.get("forbidden")
                if not isinstance(forb, list) or not all(isinstance(x, str) and _HEX_COLOR_RE.match(x) for x in forb):
                    errors.append(f"profile/catalog.json: colorPartitions.{pname}.forbidden must be a list of #RRGGBB hexes")
                else:
                    forb_set = set(forb)
                    for ck in ("primary", "secondary", "accent"):
                        cval = pval.get(ck)
                        if isinstance(cval, str) and cval in forb_set:
                            errors.append(
                                f"profile/catalog.json: colorPartitions.{pname}.{ck} ({cval}) contradicts forbidden list"
                            )

    gov = data.get("governanceParity")
    if not isinstance(gov, dict):
        errors.append("profile/catalog.json: 'governanceParity' must be an object")
    else:
        _check_exact_keys(gov, GOVERNANCE_PARITY_KEYS, "profile/catalog.json: governanceParity", errors)
        if gov.get("defaultBranch") != "main":
            errors.append("profile/catalog.json: governanceParity.defaultBranch must be 'main'")
        if gov.get("mergePolicy") != "merge":
            errors.append("profile/catalog.json: governanceParity.mergePolicy must be 'merge'")
        if gov.get("pinnedNodeRuntime") != 24:
            errors.append("profile/catalog.json: governanceParity.pinnedNodeRuntime must be 24")
        rs_spec = gov.get("ruleset")
        if not isinstance(rs_spec, dict):
            errors.append("profile/catalog.json: governanceParity.ruleset must be an object")
        else:
            _check_exact_keys(rs_spec, RULESET_SPEC_KEYS, "profile/catalog.json: governanceParity.ruleset", errors)
        fw = gov.get("privacyFirewall")
        if not isinstance(fw, dict):
            errors.append("profile/catalog.json: governanceParity.privacyFirewall must be an object")
        else:
            _check_exact_keys(fw, PRIVACY_FIREWALL_KEYS, "profile/catalog.json: governanceParity.privacyFirewall", errors)
            if fw.get("excludePrivateRepos") is not True:
                errors.append("profile/catalog.json: governanceParity.privacyFirewall.excludePrivateRepos must be true")
            excl = fw.get("excludedRepoPatterns")
            if not isinstance(excl, list) or not excl or not all(isinstance(x, str) for x in excl):
                errors.append("profile/catalog.json: governanceParity.privacyFirewall.excludedRepoPatterns must be a non-empty list of strings")
            else:
                if "hrsd-*" not in excl:
                    errors.append("profile/catalog.json: governanceParity.privacyFirewall.excludedRepoPatterns must include 'hrsd-*'")
                disallowed = sorted(set(excl) - ALLOWED_EXCLUDED_REPO_PATTERNS)
                if disallowed:
                    errors.append(
                        f"profile/catalog.json: governanceParity.privacyFirewall.excludedRepoPatterns contains unallowlisted entries {disallowed}"
                    )

    products = data.get("products")
    if not isinstance(products, list) or not products:
        errors.append("profile/catalog.json: 'products' must be a non-empty list")
        return data, errors

    seen_ids: set[str] = set()
    seen_names: set[str] = set()
    for idx, prod in enumerate(products):
        plabel = f"profile/catalog.json: products[{idx}]"
        if not isinstance(prod, dict):
            errors.append(f"{plabel} must be an object")
            continue
        _check_exact_keys(prod, PRODUCT_KEYS, plabel, errors)

        pid = prod.get("id")
        if not isinstance(pid, str) or not re.fullmatch(r"[a-z0-9-]+", pid):
            errors.append(f"{plabel}.id invalid ({pid!r})")
        elif pid in seen_ids:
            errors.append(f"{plabel}: duplicate product id {pid!r}")
        else:
            seen_ids.add(pid)

        dname = prod.get("displayName")
        if not isinstance(dname, str) or not dname.strip():
            errors.append(f"{plabel}.displayName must be a non-empty string")
        else:
            seen_names.add(dname)

        cat = prod.get("category")
        if cat not in ALLOWED_CATEGORIES:
            errors.append(f"{plabel}.category invalid ({cat!r})")

        cpart = prod.get("colorPartition")
        if not isinstance(cpart, str) or cpart not in partitions:
            errors.append(f"{plabel}.colorPartition {cpart!r} not found in caliberV21.colorPartitions")

        pub = prod.get("publicRepo")
        if not isinstance(pub, bool):
            errors.append(f"{plabel}.publicRepo must be a boolean")
        elif pub:
            repo = prod.get("repo")
            repo_url = prod.get("repoUrl")
            if not isinstance(repo, str) or not repo.startswith("AutomatestHQ/"):
                errors.append(f"{plabel}.repo must start with 'AutomatestHQ/' when publicRepo is true")
            expected_url = f"https://github.com/{repo}" if isinstance(repo, str) else None
            if repo_url != expected_url:
                errors.append(f"{plabel}.repoUrl ({repo_url!r}) != {expected_url!r}")
        else:
            if prod.get("repo") is not None or prod.get("repoUrl") is not None:
                errors.append(f"{plabel}: non-public product must set repo=null and repoUrl=null")

        _validate_https_url(prod.get("docsUrl"), f"{plabel}.docsUrl", errors)
        extra_urls = prod.get("extraUrls")
        if not isinstance(extra_urls, list):
            errors.append(f"{plabel}.extraUrls must be a list")
        else:
            for uidx, u in enumerate(extra_urls):
                _validate_https_url(u, f"{plabel}.extraUrls[{uidx}]", errors)

        for bkey in ("showInOrgProfile", "showInShaftRedirect"):
            if not isinstance(prod.get(bkey), bool):
                errors.append(f"{plabel}.{bkey} must be a boolean")

        ll, ld = prod.get("lockupLight"), prod.get("lockupDark")
        if (ll is None) != (ld is None):
            errors.append(f"{plabel}: lockupLight and lockupDark must be paired (both set or both null)")
        hl, hd = prod.get("heroLight"), prod.get("heroDark")
        if (hl is None) != (hd is None):
            errors.append(f"{plabel}: heroLight and heroDark must be paired (both set or both null)")

    for req_name in REQUIRED_CANONICAL_PRODUCTS:
        if req_name not in seen_names:
            errors.append(f"profile/catalog.json: missing canonical product {req_name!r}")

    return data, errors


def check_catalog_alignment(root: Path, catalog: dict[str, Any]) -> list[str]:
    """Verify 100% alignment across profile/catalog.json, profile/README.md, asset-manifest.json, and rulesets."""
    errors: list[str] = []

    manifest_paths: set[str] = set()
    manifest_loaded = False
    manifest_text, m_err = _read_contained_text(
        root / "profile" / "assets" / "asset-manifest.json", root, "profile/assets/asset-manifest.json"
    )
    if m_err or manifest_text is None:
        errors.append(m_err or "profile/assets/asset-manifest.json: unreadable")
    else:
        try:
            mdata = json.loads(manifest_text, object_pairs_hook=_no_dup_object_pairs)
        except ValueError as exc:
            errors.append(f"profile/assets/asset-manifest.json: invalid JSON ({exc})")
        else:
            if not isinstance(mdata, dict) or not isinstance(mdata.get("assets"), list) or not mdata["assets"]:
                errors.append("profile/assets/asset-manifest.json: must be a JSON object with non-empty 'assets' list")
            else:
                manifest_loaded = True
                for item in mdata["assets"]:
                    if isinstance(item, dict) and isinstance(item.get("path"), str):
                        manifest_paths.add(item["path"])

    readme_text, r_err = _read_contained_text(root / "profile" / "README.md", root, "profile/README.md")
    if r_err or readme_text is None:
        errors.append(r_err or "profile/README.md: unreadable")
        readme_text = ""
    else:
        errors.extend(scan_privacy_firewall(readme_text, "profile/README.md"))

    root_readme_text, rr_err = _read_contained_text(root / "README.md", root, "README.md")
    if rr_err or root_readme_text is None:
        errors.append(rr_err or "README.md: unreadable")
    else:
        errors.extend(scan_privacy_firewall(root_readme_text, "README.md"))

    catalog_public_repos: set[str] = set()
    assets_root = root / "profile" / "assets"
    assets_root_res = assets_root.resolve()
    for prod in catalog.get("products", []):
        if not isinstance(prod, dict):
            continue
        pid = prod.get("id", "<unknown>")
        dname = prod.get("displayName", "")
        if prod.get("publicRepo") is True and isinstance(prod.get("repo"), str):
            catalog_public_repos.add(prod["repo"].split("/", 1)[1].lower())

        for akey in ("lockupLight", "lockupDark", "heroLight", "heroDark"):
            rel = prod.get(akey)
            if isinstance(rel, str):
                if not _validate_safe_asset_rel(rel, f"profile/catalog.json: product {pid!r} {akey}", errors):
                    continue
                asset_path = assets_root / rel
                if _has_parent_symlink(asset_path, root) or not asset_path.is_file():
                    errors.append(f"profile/catalog.json: product {pid!r} {akey} missing on disk: profile/assets/{rel}")
                elif not asset_path.resolve().is_relative_to(assets_root_res):
                    errors.append(f"profile/catalog.json: product {pid!r} {akey} escapes profile/assets/: {rel}")
                if manifest_loaded and rel not in manifest_paths:
                    errors.append(f"profile/catalog.json: product {pid!r} {akey} not in asset-manifest.json: {rel}")

        if prod.get("showInOrgProfile") is True and readme_text:
            if dname and dname not in readme_text:
                errors.append(f"profile/README.md: missing catalog displayName {dname!r} for product {pid!r}")
            if prod.get("publicRepo") is True and prod.get("category") != "parent-brand":
                rurl = prod.get("repoUrl")
                if isinstance(rurl, str) and rurl not in readme_text:
                    errors.append(f"profile/README.md: missing catalog repoUrl {rurl!r} for product {pid!r}")
            docs_url = prod.get("docsUrl")
            if isinstance(docs_url, str) and docs_url not in readme_text:
                errors.append(f"profile/README.md: missing catalog docsUrl {docs_url!r} for product {pid!r}")
            for extra_u in prod.get("extraUrls", []) or []:
                if isinstance(extra_u, str) and extra_u not in readme_text:
                    errors.append(f"profile/README.md: missing catalog extraUrl {extra_u!r} for product {pid!r}")
            ll, ld = prod.get("lockupLight"), prod.get("lockupDark")
            if isinstance(ll, str):
                exp_light = f"{CDN_PREFIX}{ll}#gh-light-mode-only"
                if exp_light not in readme_text:
                    errors.append(f"profile/README.md: missing light lockup URL {exp_light!r} for product {pid!r}")
            if isinstance(ld, str):
                exp_dark = f"{CDN_PREFIX}{ld}#gh-dark-mode-only"
                if exp_dark not in readme_text:
                    errors.append(f"profile/README.md: missing dark lockup URL {exp_dark!r} for product {pid!r}")
            if prod.get("category") == "parent-brand":
                hl, hd = prod.get("heroLight"), prod.get("heroDark")
                if isinstance(hl, str) and not _matches_parent_hero_url(readme_text, hl, "#gh-light-mode-only"):
                    errors.append(f"profile/README.md: missing parent-brand heroLight {hl!r}")
                if isinstance(hd, str) and not _matches_parent_hero_url(readme_text, hd, "#gh-dark-mode-only"):
                    errors.append(f"profile/README.md: missing parent-brand heroDark {hd!r}")

    if readme_text:
        seen_undoc: set[str] = set()
        for variant in _decode_url_variants(readme_text):
            for m in _PUBLIC_ORG_REPO_URL_RE.finditer(variant):
                repo_slug = m.group(1).lower()
                if repo_slug not in catalog_public_repos and repo_slug not in seen_undoc:
                    seen_undoc.add(repo_slug)
                    errors.append(
                        f"profile/README.md: links to AutomatestHQ/{m.group(1)} which is not declared as a publicRepo in profile/catalog.json"
                    )

    gov = catalog.get("governanceParity")
    rs_spec = gov.get("ruleset") if isinstance(gov, dict) else None
    if isinstance(rs_spec, dict):
        rs_rel = rs_spec.get("file", ".github/rulesets/main-brand-assets.json")
        if not isinstance(rs_rel, str) or rs_rel.startswith("/") or ".." in rs_rel.split("/"):
            errors.append(f"profile/catalog.json: invalid ruleset path {rs_rel!r}")
        else:
            rs_text, rs_err = _read_contained_text(root / rs_rel, root, rs_rel)
            if rs_err or rs_text is None:
                errors.append(rs_err or f"{rs_rel}: unreadable")
            else:
                errors.extend(scan_privacy_firewall(rs_text, rs_rel))
                try:
                    rs_data = json.loads(rs_text, object_pairs_hook=_no_dup_object_pairs)
                except ValueError as exc:
                    errors.append(f"{rs_rel}: invalid JSON ({exc})")
                else:
                    _scan_decoded_json(rs_data, (), rs_rel, errors)
                    rules = rs_data.get("rules", []) if isinstance(rs_data, dict) else []
                    by_type = {r.get("type"): r for r in rules if isinstance(r, dict) and isinstance(r.get("type"), str)}
                    if rs_spec.get("requiredSignatures") is True and "required_signatures" not in by_type:
                        errors.append(f"{rs_rel}: missing required_signatures rule declared in profile/catalog.json")
                    if rs_spec.get("requireNonFastForward") is True and "non_fast_forward" not in by_type:
                        errors.append(f"{rs_rel}: missing non_fast_forward rule declared in profile/catalog.json")
                    if rs_spec.get("requireDeletionProtection") is True and "deletion" not in by_type:
                        errors.append(f"{rs_rel}: missing deletion rule declared in profile/catalog.json")
                    exp_methods = rs_spec.get("allowedMergeMethods")
                    if isinstance(exp_methods, list):
                        pr_rule = by_type.get("pull_request")
                        pr_params = pr_rule.get("parameters", {}) if isinstance(pr_rule, dict) else {}
                        actual_methods = pr_params.get("allowed_merge_methods") if isinstance(pr_params, dict) else None
                        if actual_methods != exp_methods:
                            errors.append(
                                f"{rs_rel}: pull_request.parameters.allowed_merge_methods ({actual_methods!r}) != catalog {exp_methods!r}"
                            )
                    exp_checks = rs_spec.get("requiredStatusChecks")
                    if isinstance(exp_checks, list):
                        sc_rule = by_type.get("required_status_checks")
                        sc_params = sc_rule.get("parameters", {}) if isinstance(sc_rule, dict) else {}
                        sc_list = sc_params.get("required_status_checks", []) if isinstance(sc_params, dict) else []
                        actual_contexts = [c.get("context") for c in sc_list if isinstance(c, dict)]
                        for ctx in exp_checks:
                            if ctx not in actual_contexts:
                                errors.append(
                                    f"{rs_rel}: missing required status check context {ctx!r} declared in profile/catalog.json"
                                )

    return errors


def check_repo(root: Path) -> list[str]:
    root = root.resolve()
    catalog, cat_errs = validate_catalog(root)
    if catalog is None:
        return cat_errs
    return cat_errs + check_catalog_alignment(root, catalog)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = ap.parse_args()
    errors = check_repo(args.root)
    if errors:
        print(f"CATALOG_PARITY_FAIL ({len(errors)}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print("CATALOG_PARITY_PASS: profile/catalog.json, profile/README.md, asset-manifest.json, rulesets & privacy firewall verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
