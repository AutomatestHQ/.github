#!/usr/bin/env python3
"""Validate AutomatestHQ/.github Caliber v2.1 SVG, PNG, lockup, and README contracts."""
from __future__ import annotations

import argparse
import colorsys
import hashlib
import html
import json
import math
import posixpath
import re
import struct
import sys
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from html.parser import HTMLParser
from pathlib import Path

PNG_SIG = b"\x89PNG\r\n\x1a\n"

# 33 canonical banned legacy hexes (from automatest-brain surfaces-registry.json).
BANNED_LEGACY_HEXES = frozenset({
    "#06080D", "#10141C", "#161C28", "#F2F7FF", "#FF3B4D", "#2F7DFF", "#61D4FF", "#1B5FD6",
    "#0A6FBF", "#0060A8", "#006EC0", "#0162AB", "#00E5FF", "#474747", "#484848", "#083344",
    "#06B6D4", "#0B1220", "#07111F", "#102A31", "#00263F", "#AF0505", "#FFB547", "#FFC46B",
    "#7FD8C4", "#4CC2FF", "#8CC8FF", "#7CC4FA", "#F5FDFF", "#DFF5F4", "#0EA5E9", "#14B8A6",
    "#E11D48",
})
BANNED_LEGACY_RGB = frozenset(
    (int(hx[1:3], 16), int(hx[3:5], 16), int(hx[5:7], 16)) for hx in BANNED_LEGACY_HEXES
)
BANNED_LEGACY_RGB_TO_HEX: dict[tuple[int, int, int], str] = {
    (int(hx[1:3], 16), int(hx[3:5], 16), int(hx[5:7], 16)): hx for hx in BANNED_LEGACY_HEXES
}
BANNED_BADGE_HEXES = frozenset({hx.lstrip("#") for hx in BANNED_LEGACY_HEXES} | {"00796B", "526378"})

ASSET_MANIFEST_FILE = "asset-manifest.json"
EXPECTED_ASSET_MANIFEST_SCHEMA = "caliber-asset-manifest/v1"
EXPECTED_ASSET_MANIFEST_VERSION = "1.0.0"
EXPECTED_ASSET_MANIFEST_CALIBER_SPEC = "2.1"
ALLOWED_ASSET_TYPES = frozenset({"svg", "png", "gif", "woff2", "ttf", "css", "json"})
_ASSET_MANIFEST_ROOT_KEYS = frozenset({"schema", "version", "caliberSpec", "bannedLegacyHexCount", "assetCount", "assets"})
_ASSET_MANIFEST_BASE_ENTRY_KEYS = frozenset({"path", "type", "bytes", "sha256", "caliberV21Compliant"})
_ASSET_MANIFEST_IMG_ENTRY_KEYS = _ASSET_MANIFEST_BASE_ENTRY_KEYS | frozenset({"width", "height"})
_PNG_MAX_PIXELS = 16_777_216
_PNG_BANNED_HEX_CACHE: dict[str, tuple[str, ...]] = {}

EXPECTED_PNG_DIMS: dict[str, tuple[int, int]] = {
    "automatest-github-hero-banner.png": (1280, 360),
    "automatest-logo-400x400.png": (400, 400),
    "automatest-logo-800x800.png": (800, 800),
    "automatest-master-profile-1440.png": (1440, 1440),
    "automatest-wordmark-clean.png": (2048, 440),
    "hero-dark.png": (1280, 360),
    "hero-light.png": (1280, 360),
    "sig-banner-480x96.png": (480, 96),
    "sig-banner-960x192.png": (960, 192),
    "sig-mark-128.png": (128, 128),
    "sig-mark-64.png": (64, 64),
    "wordmark-clean.png": (2048, 440),
}

# Pinned live-URL assets referenced externally (Gmail signatures, Organization.logo JSON-LD).
# Re-sync only against matching automatest-brain output with an issue reference (e.g. #12).
# sig-banner-{960x192,480x96}.png match automatest-brain@e8fedfa25840
# brand/automatest/identity/{out,signature}/ (24521 B and 11926 B; Drive-synced).
PINNED_PNG_SHA256: dict[str, str] = {
    "sig-mark-128.png": "dc3425e7a87ed04195ffd4eeb9b94c898897807fb9795d964ec3c1da3008bd3c",
    "sig-mark-64.png": "c8ae1b5392bda4cf2a35fc1c49c7bed495025a46b77ef365f9b95ce075ba3a31",
    "sig-banner-960x192.png": "bd2d9ea21a9afa8a987be8880544479783b85f71d27e5495bf2f27e681b58e00",
    "sig-banner-480x96.png": "79ef1c821825259c60fdeae8a1b2f13cb52a4393038ae09e67a2ccacc549c957",
    "automatest-master-profile-1440.png": "d9458841ba8c811cad83674cdb56437f5a95fb692468206725b934467a5ab9df",
}
CROSS_REPO_SIG_BANNERS: tuple[str, ...] = ("sig-banner-960x192.png", "sig-banner-480x96.png")
# Hosted PNGs -> (brain identity subdirs to verify, canonical filename in brain identity/out/manifest.json).
CROSS_REPO_BRAIN_ASSETS: dict[str, tuple[tuple[str, ...], str]] = {
    "sig-banner-960x192.png": (("out", "signature"), "sig-banner-960x192.png"),
    "sig-banner-480x96.png": (("out", "signature"), "sig-banner-480x96.png"),
    "sig-mark-128.png": (("out", "signature"), "sig-mark-128.png"),
    "sig-mark-64.png": (("out", "signature"), "sig-mark-64.png"),
    "automatest-master-profile-1440.png": (("out",), "avatar-1440x1440-white-square.png"),
    "automatest-logo-400x400.png": (("out",), "avatar-linkedin-400x400.png"),
}
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

LOCKUP_W, LOCKUP_H = 2400.0, 1024.0
WIDE_LOCKUP_H = 240.0
CALIBER_CANONICAL_NAMES: dict[str, str] = {
    "automatest": "Automatest",
    "shaft": "SHAFT Engine",
    "chaos-engine": "Chaos Engine",
    "chaos-terminal": "Chaos Terminal",
    "chaos-control": "Chaos Control",
    "chaos-cut": "Chaos Cut",
    "chaos-vr": "Chaos VR",
    "chaos-hub": "Chaos Hub",
    "omg": "One More Game",
}
CALIBER_EXTRA_SVGS: dict[str, tuple[float, float, str]] = {
    "automatest-wordmark.svg": (2048.0, 440.0, "Automatest"),
    "automatest-wordmark-caliber.svg": (1120.0, 240.0, "Automatest"),
    "chaosvr-symbol.svg": (1024.0, 1024.0, "Chaos VR app icon (1024x1024)"),
    "chaos-vr-symbol-light.svg": (1024.0, 1024.0, "Chaos VR Green Lantern Voxel Emerald emblem (light)"),
    "chaos-vr-symbol-dark.svg": (1024.0, 1024.0, "Chaos VR Green Lantern Voxel Emerald emblem (dark)"),
    "chaos-vr-favicon-32.svg": (32.0, 32.0, "Chaos VR favicon (32x32)"),
    "omg-symbol-primary.svg": (1024.0, 1024.0, "One More Game"),
    "omg-favicon-32.svg": (32.0, 32.0, "One More Game"),
}
CHAOS_CANONICAL_PRODUCT_NAMES: tuple[str, ...] = (
    "Chaos Control",
    "Chaos Terminal",
    "Chaos VR",
    "Chaos Hub",
    "Chaos Engine",
    "Chaos Cut",
)
_JOINED_CHAOS_PRODUCT_RE = re.compile(r"(?<![A-Za-z0-9])Chaos(?:Control|Terminal|VR|Hub|Engine|Cut)(?![A-Za-z0-9])")
CHAOS_VR_REQUIRED_HEXES: tuple[str, ...] = ("#3C8527", "#4ADE32")
CHAOS_VR_MIN_BOLD_RADIUS_DP = 28.5
CHAOS_VR_MAX_ALLOWED_RADIUS_DP = 31.0
CHAOS_VR_ADAPTIVE_CENTER_DP = 54.0
CHAOS_VR_SYMBOL_SVGS: frozenset[str] = frozenset({
    "chaosvr-symbol.svg",
    "chaos-vr-symbol-light.svg",
    "chaos-vr-symbol-dark.svg",
    "chaos-vr-favicon-32.svg",
})
CHAOS_VR_LOCKUP_SVGS: frozenset[str] = frozenset({
    "chaos-vr-lockup-light.svg",
    "chaos-vr-lockup-dark.svg",
})
CALIBER_FONTS_EXPECTED: tuple[str, ...] = (
    "CaliberDisplay-Bold.woff2",
    "CaliberDisplay-SemiBold.woff2",
    "CaliberText-Medium.woff2",
    "CaliberText-Regular.woff2",
)
CALIBER_TTFS_EXPECTED: tuple[str, ...] = (
    "CaliberDisplay-Bold.ttf",
    "CaliberDisplay-SemiBold.ttf",
    "CaliberText-Medium.ttf",
    "CaliberText-Regular.ttf",
)
EXPECTED_MANIFEST_SCHEMA = "caliber-font-manifest/v1"
EXPECTED_MANIFEST_VERSION = "1.0.0"
EXPECTED_FONT_SUITE_ID = "caliber-duo-v1"
CALIBER_FONT_SPECS: dict[str, tuple[str, str, int, str]] = {
    "CaliberDisplay-Bold.woff2": ("Caliber Display", "Bold", 700, "CaliberDisplay-Bold.ttf"),
    "CaliberDisplay-SemiBold.woff2": ("Caliber Display", "SemiBold", 600, "CaliberDisplay-SemiBold.ttf"),
    "CaliberText-Medium.woff2": ("Caliber Text", "Medium", 500, "CaliberText-Medium.ttf"),
    "CaliberText-Regular.woff2": ("Caliber Text", "Regular", 400, "CaliberText-Regular.ttf"),
}
_SVG_FORBIDDEN_TAGS = frozenset({
    "text", "script", "foreignobject", "image", "style", "use",
    "animate", "set", "feimage", "animatetransform", "animatemotion",
    "animatecolor", "discard", "a",
})
_CSS_URL_RE = re.compile(r"url\(\s*(?:\"([^\"]*)\"|'([^']*)'|([^)\s\"']+))\s*\)", re.I)
_MD_URL_RE = re.compile(r"https?://[^\s\"'<>`)]+", re.I)
COLOR_ATTRS = (
    "fill",
    "stroke",
    "stop-color",
    "flood-color",
    "lighting-color",
    "color",
    "solid-color",
    "background",
    "background-color",
    "outline",
    "outline-color",
)
_NON_PAINT_TAGS = frozenset({"title", "desc", "metadata"})
_NON_RENDER_CONTAINERS = frozenset({"defs", "clippath", "mask", "pattern", "symbol"})
_NUM_RE = r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?"
_PATH_TOKEN_RE = re.compile(rf"[A-Za-z]|{_NUM_RE}")
_TF_OP_RE = re.compile(r"([a-zA-Z]+)\s*\(([^)]*)\)")
_URL_FUNC_RE = re.compile(r"url\s*\([^)]*\)", re.I)
_HEX_RE = re.compile(r"#([0-9a-fA-F]{3,8})(?![0-9a-fA-F])")
_FUNC_COLOR_RE = re.compile(r"(rgba?|hsla?)\s*\(([^)]*)\)", re.I)
_SHIELDS_URL_RE = re.compile(
    r"(?:https?:)?//img\.shields\.io/(?:badge|static/v1)(?:[^\s\"'<>`()]|\([^)\s\"'<>`]*\))*",
    re.I,
)
_PATH_SEP_UNIT = r"(?:[/\\]|%2[fF]|%5[cC])"
_ASSET_URL_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9+.:,/;?#%@\\-])(https?):)?({_PATH_SEP_UNIT}+)raw\.githubusercontent\.com({_PATH_SEP_UNIT}[^\s\"'<>`)]*)",
    re.I,
)
_PINNED_COMMIT_SHA_RE = re.compile(r"[0-9a-f]{40}")
_CENTRAL_HERO_DIR = "heroes/automatest-hq-dot-github/"


def _is_allowed_asset_ref(ref: str, asset_rel: str, *, bad_prefix: bool = False) -> bool:
    if ref == "main":
        return True
    if bad_prefix or not _PINNED_COMMIT_SHA_RE.fullmatch(ref):
        return False
    if not asset_rel.startswith(_CENTRAL_HERO_DIR):
        return False
    segs = asset_rel.split("/")
    return (
        len(segs) == 3
        and all(seg and seg not in (".", "..") for seg in segs)
        and "\\" not in asset_rel
        and "%" not in asset_rel
        and "\x00" not in asset_rel
        and asset_rel.lower().endswith(".gif")
    )
_PRIVATE_REPO_URL_RE = re.compile(
    r"(?:raw\.githubusercontent\.com(?::\d+)?/|api\.github\.com(?::\d+)?/repos/|(?:www\.)?github\.com(?::\d+)?[:/]+)AutomatestHQ/chaos-hub(?![a-zA-Z0-9_-])",
    re.I,
)
_BADGE_HEX_ALT = "|".join(re.escape(hx) for hx in sorted(BANNED_BADGE_HEXES))
_BADGE_HEX_PAT = re.compile(
    rf"(?:-|(?:label|logo)?color[AB]?=\s*#?\s*)({_BADGE_HEX_ALT})(?:[0-9a-f]{{2}})?(?:\.(?:svg|png|json)\b|[?&\"'#)\s]|$)",
    re.I,
)
_BADGE_FUNC_COLOR_RE = re.compile(r"(?:[-=]\s*)((?:rgba?|hsla?)\([^)]*\))", re.I)
_MD_REF_DEF_RE = re.compile(r"^[ \t]{0,3}\[([^\]]+)\]:[ \t]*(?:<([^>]+)>|(\S+))", re.M)
_LOCAL_ASSET_RE = re.compile(
    rf"(?:^|[\s(\"'=/\\`])(?:\.([/\\]))?(profile{_PATH_SEP_UNIT}[A-Za-z0-9._%/\\-]*)",
    re.I,
)
_ASSETS_TAIL_RE = re.compile(rf"assets({_PATH_SEP_UNIT})(.*)", re.I)
_HEX_BOUNDARY_CACHE: dict[str, re.Pattern[str]] = {}

# Affine 2D matrix stored as (a, b, c, d, e, f) for x' = a*x + c*y + e, y' = b*x + d*y + f.
Matrix = tuple[float, float, float, float, float, float]
IDENTITY: Matrix = (1.0, 0.0, 0.0, 1.0, 0.0, 0.0)


def _mul(m1: Matrix, m2: Matrix) -> Matrix:
    a1, b1, c1, d1, e1, f1 = m1
    a2, b2, c2, d2, e2, f2 = m2
    return (
        a1 * a2 + c1 * b2,
        b1 * a2 + d1 * b2,
        a1 * c2 + c1 * d2,
        b1 * c2 + d1 * d2,
        a1 * e2 + c1 * f2 + e1,
        b1 * e2 + d1 * f2 + f1,
    )


def _apply(m: Matrix, x: float, y: float) -> tuple[float, float]:
    return (m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5])


def _finite(val: float, ctx: str) -> float:
    if not math.isfinite(val):
        raise ValueError(f"non-finite number in {ctx}: {val!r}")
    return val


_CSS_WS_CHARS = " \t\r\n\f"
_CSS_WS_COMMA_RE = re.compile(r"[ \t\r\n\f,]+")
_PATH_SEP_RE = re.compile(r"^[ \t\r\n\f,]*$")


def _parse_float(raw: str, ctx: str | None = None) -> float:
    label = ctx if ctx is not None else raw
    s = raw.strip(_CSS_WS_CHARS)
    if not s or any(ch.isspace() for ch in s):
        raise ValueError(f"invalid number in {label!r}")
    if "_" in s:
        raise ValueError(f"invalid number (underscore) in {label!r}")
    return _finite(float(s), label)


def _parse_num(raw: str) -> float:
    s = raw.strip(_CSS_WS_CHARS)
    if s.lower().endswith("px"):
        s = s[:-2].strip(_CSS_WS_CHARS)
    return _parse_float(s, raw)


def _parse_transform(tf: str) -> Matrix:
    mat = IDENTITY
    s = (tf or "").strip(_CSS_WS_CHARS)
    if not s:
        return mat
    pos = 0
    for m in _TF_OP_RE.finditer(s):
        if s[pos : m.start()].strip(_CSS_WS_CHARS):
            raise ValueError(f"unsupported transform syntax {tf!r}")
        pos = m.end()
        op = m.group(1).lower()
        nums = [_parse_float(v, tf) for v in _CSS_WS_COMMA_RE.split(m.group(2).strip(_CSS_WS_CHARS)) if v]
        if op == "translate" and len(nums) in (1, 2):
            local = (1.0, 0.0, 0.0, 1.0, nums[0], nums[1] if len(nums) == 2 else 0.0)
        elif op == "scale" and len(nums) in (1, 2):
            sy = nums[1] if len(nums) == 2 else nums[0]
            local = (nums[0], 0.0, 0.0, sy, 0.0, 0.0)
        elif op == "matrix" and len(nums) == 6:
            local = (nums[0], nums[1], nums[2], nums[3], nums[4], nums[5])
        else:
            raise ValueError(f"unsupported transform {op}({m.group(2)})")
        mat = _mul(mat, local)
    if s[pos:].strip(_CSS_WS_CHARS):
        raise ValueError(f"unsupported transform trailing text {tf!r}")
    return mat


_IMPORTANT_RE = re.compile(r"![ \t\r\n\f]*important[ \t\r\n\f]*$", re.I)


def _has_active_scheme_before_ws(text: str, pos: int) -> bool:
    if pos <= 0 or text[pos - 1] not in " \t\r\n":
        return False
    i = pos
    while i > 0 and text[i - 1] in " \t\r\n":
        i -= 1
    j = i
    while j > 0 and text[j - 1] not in " \t\r\n\"'<>()`":
        j -= 1
    return text[j:i].lower().startswith(("javascript:", "vbscript:", "data:"))


def _has_unquoted_bang(val: str) -> bool:
    quote: str | None = None
    i = 0
    while i < len(val):
        ch = val[i]
        if quote is not None:
            if ch == "\\" and i + 1 < len(val):
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "!":
            return True
        i += 1
    return False


def _parse_style_full(style: str) -> tuple[list[tuple[str, str]], list[str], str]:
    if not style:
        return [], [], ""
    clean, errs = _strip_css_comments(style)
    items, split_errs = _split_css_top_level(clean, ";")
    all_errs = list(dict.fromkeys([*errs, *split_errs]))
    out: list[tuple[str, str]] = []
    for item in items:
        if ":" in item:
            k, v = item.split(":", 1)
            key = k.strip(_CSS_WS_CHARS).lower()
            if key:
                out.append((key, v.strip(_CSS_WS_CHARS)))
    return out, all_errs, clean


def _resolve_style(items: list[tuple[str, str]]) -> dict[str, str]:
    out: dict[str, str] = {}
    imp: set[str] = set()
    for k, v in items:
        m = _IMPORTANT_RE.search(v)
        is_imp = m is not None
        cleaned = (v[: m.start()] if m is not None else v).strip(_CSS_WS_CHARS)
        if not cleaned or _has_unquoted_bang(cleaned):
            continue
        if is_imp or k not in imp:
            out[k] = cleaned
            if is_imp:
                imp.add(k)
    return out


def _parse_style(style: str) -> dict[str, str]:
    items, _, _ = _parse_style_full(style)
    return _resolve_style(items)


def _normalize_colors_with_alpha(val: str) -> tuple[list[tuple[str, float]], list[str]]:
    """Return ([(#RRGGBB, alpha 0..1), ...], syntax errors)."""
    found: list[tuple[str, float]] = []
    errors: list[str] = []
    v = _URL_FUNC_RE.sub(" ", (val or "").strip()).strip()
    if not v or v.lower() in ("none", "transparent", "currentcolor", "inherit"):
        return found, errors
    for m in _HEX_RE.finditer(v):
        h = m.group(1).upper()
        if len(h) in (3, 4):
            alpha = int(h[3] * 2, 16) / 255.0 if len(h) == 4 else 1.0
            found.append((f"#{''.join(ch * 2 for ch in h[:3])}", alpha))
        elif len(h) in (6, 8):
            alpha = int(h[6:8], 16) / 255.0 if len(h) == 8 else 1.0
            found.append((f"#{h[:6]}", alpha))
        else:
            errors.append(f"invalid hex color #{h}")
    for m in _FUNC_COLOR_RE.finditer(v):
        kind = m.group(1).lower()
        parts = [p.strip(_CSS_WS_CHARS) for p in re.split(r"[ \t\r\n\f,/]+", m.group(2).strip(_CSS_WS_CHARS)) if p.strip(_CSS_WS_CHARS)]
        if len(parts) < 3:
            errors.append(f"invalid color {m.group(0)!r}")
            continue
        try:
            alpha = 1.0
            if len(parts) >= 4:
                ap = parts[3]
                alpha = _parse_float(ap[:-1], ap) / 100.0 if ap.endswith("%") else _parse_float(ap, ap)
            if kind.startswith("rgb"):
                rgb = [
                    round(_parse_float(p[:-1], p) * 2.55) if p.endswith("%") else round(_parse_float(p, p))
                    for p in parts[:3]
                ]
                r, g, b = (max(0, min(255, c)) for c in rgb)
            else:
                h_raw = _parse_float(re.sub(r"deg$", "", parts[0], flags=re.I), parts[0])
                hue = (h_raw % 360.0) / 360.0
                sat_raw = parts[1][:-1] if parts[1].endswith("%") else parts[1]
                lig_raw = parts[2][:-1] if parts[2].endswith("%") else parts[2]
                sat = _parse_float(sat_raw, parts[1]) / 100.0
                lig = _parse_float(lig_raw, parts[2]) / 100.0
                rf, gf, bf = colorsys.hls_to_rgb(hue, max(0.0, min(1.0, lig)), max(0.0, min(1.0, sat)))
                r, g, b = (round(rf * 255), round(gf * 255), round(bf * 255))
        except ValueError:
            errors.append(f"invalid color {m.group(0)!r}")
            continue
        found.append((f"#{r:02X}{g:02X}{b:02X}", max(0.0, min(1.0, alpha))))
    return found, errors


def _normalize_colors(val: str) -> tuple[list[str], list[str]]:
    pairs, errs = _normalize_colors_with_alpha(val)
    return [c for c, _ in pairs], errs


def _hex_pat(hx: str) -> re.Pattern[str]:
    raw = hx.lstrip("#").casefold()
    pat = _HEX_BOUNDARY_CACHE.get(raw)
    if pat is None:
        pat = re.compile(
            rf"(?:(?:%23|#)[0-9a-f]{{2}}{re.escape(raw)}|(?:%23|#){re.escape(raw)}(?:[0-9a-f]{{2}})?|0x[0-9a-f]{{2}}{re.escape(raw)}|0x{re.escape(raw)})(?![0-9a-f])",
            re.I,
        )
        _HEX_BOUNDARY_CACHE[raw] = pat
    return pat


def _scan_text_legacy_hexes(label: str, text: str) -> list[str]:
    return [f"{label}: contains banned legacy hex {hx}" for hx in sorted(BANNED_LEGACY_HEXES) if _hex_pat(hx).search(text)]


def _check_color_token(label: str, hx: str, product: str) -> list[str]:
    errs: list[str] = []
    if hx in BANNED_LEGACY_HEXES:
        errs.append(f"{label}: contains banned legacy hex {hx}")
    if product.startswith("shaft") and hx in ("#C4162A", "#526378"):
        errs.append(f"{label}: SHAFT SVG must not contain {hx}")
    elif product.startswith("chaos-hub") and hx in ("#005596", "#00335C"):
        errs.append(f"{label}: Chaos Hub SVG must not contain {hx}")
    elif product.startswith("chaos") and hx == "#005596":
        errs.append(f"{label}: Chaos* SVG must not contain #005596")
    elif product == "automatest" and hx == "#526378":
        errs.append(f"{label}: Automatest SVG must not contain {hx}")
    elif product == "omg" and hx in ("#005596", "#00335C", "#C4162A", "#526378"):
        errs.append(f"{label}: One More Game SVG must not contain {hx}")
    return errs


def _path_points(d: str, mat: Matrix) -> list[tuple[float, float]]:
    toks: list[str] = []
    pos = 0
    for m in _PATH_TOKEN_RE.finditer(d):
        if not _PATH_SEP_RE.match(d[pos : m.start()]):
            raise ValueError(f"malformed path data near {d[pos : m.start()]!r}")
        toks.append(m.group(0))
        pos = m.end()
    if not _PATH_SEP_RE.match(d[pos:]):
        raise ValueError(f"malformed path data near {d[pos:]!r}")
    pts: list[tuple[float, float]] = []
    cx = cy = sx = sy = 0.0
    cmd = ""
    i = 0
    while i < len(toks):
        tok = toks[i]
        if tok.isalpha():
            cmd = tok
            i += 1
            if cmd in ("Z", "z"):
                cx, cy = sx, sy
            elif cmd not in ("M", "m", "L", "l", "H", "h", "V", "v"):
                raise ValueError(f"unsupported path command {cmd!r}")
            continue
        if cmd in ("M", "m", "L", "l") and i + 1 < len(toks):
            nx, ny = _parse_float(toks[i], d), _parse_float(toks[i + 1], d)
            i += 2
            cx, cy = (cx + nx, cy + ny) if cmd.islower() else (nx, ny)
            if cmd in ("M", "m"):
                sx, sy = cx, cy
                cmd = "l" if cmd == "m" else "L"
        elif cmd in ("H", "h"):
            nx = _parse_float(toks[i], d)
            i += 1
            cx = cx + nx if cmd == "h" else nx
        elif cmd in ("V", "v"):
            ny = _parse_float(toks[i], d)
            i += 1
            cy = cy + ny if cmd == "v" else ny
        else:
            raise ValueError(f"malformed path data near {tok!r}")
        pts.append(_apply(mat, cx, cy))
    if not pts:
        raise ValueError("empty path data")
    return pts


def _path_bbox(d: str, mat: Matrix) -> tuple[float, float, float, float]:
    pts = _path_points(d, mat)
    xs = [p[0] for p in pts]
    ys = [p[1] for p in pts]
    return min(xs), min(ys), max(xs), max(ys)


def _rect_bbox(node: ET.Element, mat: Matrix, canvas_w: float, canvas_h: float) -> tuple[float, float, float, float]:
    st = _parse_style(node.attrib.get("style", ""))
    x = _parse_num(st.get("x") or node.attrib.get("x", "0"))
    y = _parse_num(st.get("y") or node.attrib.get("y", "0"))
    w_raw = (st.get("width") or node.attrib.get("width", "0")).strip()
    h_raw = (st.get("height") or node.attrib.get("height", "0")).strip()
    w = canvas_w if w_raw == "100%" else _parse_num(w_raw)
    h = canvas_h if h_raw == "100%" else _parse_num(h_raw)
    pts = [_apply(mat, x, y), _apply(mat, x + w, y), _apply(mat, x, y + h), _apply(mat, x + w, y + h)]
    xs = [p[0] for p in pts]
    ys = [p[1] for p in pts]
    return min(xs), min(ys), max(xs), max(ys)


def _is_hidden_or_translucent(node: ET.Element) -> bool:
    st = _parse_style(node.attrib.get("style", ""))
    if (st.get("display") or node.attrib.get("display", "")).strip().lower() == "none":
        return True
    if (st.get("visibility") or node.attrib.get("visibility", "")).strip().lower() == "hidden":
        return True
    for op_attr in ("opacity", "fill-opacity"):
        raw = st.get(op_attr) or node.attrib.get(op_attr)
        if raw is not None:
            try:
                if _parse_num(raw) < 1.0:
                    return True
            except ValueError:
                return True
    return False


def _white_tile_bbox(
    node: ET.Element,
    mat: Matrix,
    canvas_w: float,
    canvas_h: float,
    *,
    inh_hidden: bool = False,
) -> tuple[float, float, float, float] | None:
    if node.tag.rsplit("}", 1)[-1] != "rect" or inh_hidden or _is_hidden_or_translucent(node):
        return None
    st = _parse_style(node.attrib.get("style", ""))
    fill_raw = st.get("fill") or node.attrib.get("fill", "")
    pairs, _ = _normalize_colors_with_alpha(fill_raw)
    if not any(col == "#FFFFFF" and alpha >= 1.0 for col, alpha in pairs):
        return None
    try:
        x0, y0, x1, y1 = _rect_bbox(node, mat, canvas_w, canvas_h)
    except ValueError:
        return None
    if (x1 - x0) >= 500 and (y1 - y0) >= 500:
        return (x0, y0, x1, y1)
    return None


def _inside_any_tile(bbox: tuple[float, float, float, float], tiles: list[tuple[float, float, float, float]]) -> bool:
    x0, y0, x1, y1 = bbox
    return any(x0 >= tx0 - 1 and y0 >= ty0 - 1 and x1 <= tx1 + 1 and y1 <= ty1 + 1 for tx0, ty0, tx1, ty1 in tiles)


def _read_stroke_width(label: str, node: ET.Element, inh_sw: float, errors: list[str] | None) -> float:
    base = max(0.0, inh_sw)
    cur = base
    attr_raw = node.attrib.get("stroke-width")
    if attr_raw is not None:
        if attr_raw.strip(_CSS_WS_CHARS).lower() == "inherit":
            cur = base
        else:
            try:
                val = _parse_num(attr_raw)
            except ValueError:
                if errors is not None:
                    errors.append(f"{label}: invalid stroke-width {attr_raw!r}")
            else:
                if val < 0:
                    if errors is not None:
                        errors.append(f"{label}: negative stroke-width {attr_raw!r}")
                else:
                    cur = val
    style_items, _, _ = _parse_style_full(node.attrib.get("style", ""))
    has_imp = False
    for k, v in style_items:
        if k != "stroke-width":
            continue
        m = _IMPORTANT_RE.search(v)
        is_imp = m is not None
        cleaned = (v[: m.start()] if m is not None else v).strip(_CSS_WS_CHARS)
        if not cleaned or _has_unquoted_bang(cleaned):
            continue
        if cleaned.lower() == "inherit":
            if is_imp or not has_imp:
                cur = base
                if is_imp:
                    has_imp = True
            continue
        try:
            val = _parse_num(cleaned)
        except ValueError:
            if errors is not None:
                errors.append(f"{label}: invalid stroke-width {cleaned!r}")
            continue
        if val < 0:
            if errors is not None:
                errors.append(f"{label}: negative stroke-width {cleaned!r}")
            continue
        if is_imp or not has_imp:
            cur = val
            if is_imp:
                has_imp = True
    return cur


def _audit_svg_tree(label: str, root: ET.Element, root_product: str, is_dark: bool, canvas_w: float, canvas_h: float) -> list[str]:
    errors: list[str] = []
    white_tiles: list[tuple[float, float, float, float]] = []

    def collect_tiles(node: ET.Element, mat: Matrix, hidden: bool) -> None:
        tag = node.tag.rsplit("}", 1)[-1]
        if tag in _NON_PAINT_TAGS or tag.lower() in _NON_RENDER_CONTAINERS:
            return
        try:
            cur_mat = _mul(mat, _parse_transform(node.attrib.get("transform", "")))
        except ValueError:
            return
        cur_hidden = hidden or _is_hidden_or_translucent(node)
        tb = _white_tile_bbox(node, cur_mat, canvas_w, canvas_h, inh_hidden=hidden)
        if tb is not None:
            white_tiles.append(tb)
        for ch in node:
            collect_tiles(ch, cur_mat, cur_hidden)

    if is_dark:
        collect_tiles(root, IDENTITY, False)

    def walk(node: ET.Element, mat: Matrix, inh_fill: str, inh_sw: float, inh_product: str) -> None:
        tag = node.tag.rsplit("}", 1)[-1]
        if tag in _NON_PAINT_TAGS:
            return
        if tag.lower() == "style":
            css, css_errs = _strip_css_comments("".join(node.itertext()))
            errors.extend(f"{label} <style>: {ce}" for ce in css_errs)
            if "\\" in css:
                errors.append(f"{label} <style>: forbidden CSS escape")
            cols, c_errs = _normalize_colors(css)
            errors.extend(f"{label} <style>: {ce}" for ce in c_errs)
            for hx in cols:
                errors.extend(_check_color_token(f"{label} <style>", hx, inh_product))
                if is_dark and hx == "#00335C":
                    errors.append(f"{label} <style>: dark SVG must not set #00335C in CSS")
            cur_sw = _read_stroke_width(label, node, inh_sw, errors)
            for ch in node:
                walk(ch, mat, inh_fill, cur_sw, inh_product)
            return
        try:
            loc = _parse_transform(node.attrib.get("transform", ""))
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
            loc = IDENTITY
        cur_mat = _mul(mat, loc)
        style_raw = node.attrib.get("style", "")
        style_items, style_errs, style_clean = _parse_style_full(style_raw)
        errors.extend(f"{label} style: {ce}" for ce in style_errs)
        if "\\" in style_clean:
            errors.append(f"{label} style: forbidden CSS escape")
        st = _resolve_style(style_items)
        cur_fill = st.get("fill") or node.attrib.get("fill", inh_fill)
        node_product = (node.attrib.get("data-product") or "").casefold()
        cur_product = root_product if (node is root and root_product) else (node_product or inh_product)
        cur_sw = _read_stroke_width(label, node, inh_sw, errors)

        color_vals: list[str] = [v for k, v in style_items if k in COLOR_ATTRS]
        for attr in COLOR_ATTRS:
            if attr in node.attrib:
                color_vals.append(node.attrib[attr])
        for cv in color_vals:
            cols, c_errs = _normalize_colors(cv)
            errors.extend(f"{label}: {ce}" for ce in c_errs)
            for hx in cols:
                errors.extend(_check_color_token(label, hx, cur_product))

        if is_dark and tag in ("rect", "path"):
            fill_cols, _ = _normalize_colors(cur_fill)
            if "#00335C" in fill_cols:
                try:
                    bbox = (
                        _rect_bbox(node, cur_mat, canvas_w, canvas_h)
                        if tag == "rect"
                        else _path_bbox(node.attrib.get("d", ""), cur_mat)
                    )
                except ValueError as exc:
                    errors.append(f"{label}: cannot inspect dark-mode #00335C shape ({exc})")
                else:
                    bw, bh = bbox[2] - bbox[0], bbox[3] - bbox[1]
                    if bw >= 500 and bh >= 100 and not _inside_any_tile(bbox, white_tiles):
                        errors.append(f"{label}: dark SVG uses forbidden #00335C background slab ({bw:.0f}x{bh:.0f})")

        for ch in node:
            walk(ch, cur_mat, cur_fill, cur_sw, cur_product)

    walk(root, IDENTITY, "", 0.0, root_product)
    return errors


def _check_lockup_geometry(
    label: str,
    root: ET.Element,
    canvas_w: float,
    canvas_h: float,
    *,
    report_stroke_errors: bool = True,
) -> list[str]:
    errors: list[str] = []
    sw_errors = errors if report_stroke_errors else None
    vb_raw = (root.attrib.get("viewBox") or "").strip(_CSS_WS_CHARS)
    try:
        vb = [_parse_float(v, vb_raw) for v in _CSS_WS_COMMA_RE.split(vb_raw) if v]
    except ValueError:
        vb = []
    if vb != [0.0, 0.0, LOCKUP_W, LOCKUP_H]:
        errors.append(f"{label}: lockup viewBox {vb_raw!r} != '0 0 {int(LOCKUP_W)} {int(LOCKUP_H)}'")
    par = (root.attrib.get("preserveAspectRatio") or "").strip().lower()
    if "none" in par.split():
        errors.append(f"{label}: lockup must not set preserveAspectRatio containing 'none'")

    emblem_right: float | None = None
    wordmark_left: float | None = None
    wordmark_right: float | None = None

    def walk(node: ET.Element, mat: Matrix, in_wordmark: bool, inh_sw: float, hidden: bool) -> None:
        nonlocal emblem_right, wordmark_left, wordmark_right
        tag = node.tag.rsplit("}", 1)[-1]
        if tag in _NON_PAINT_TAGS or tag.lower() in _NON_RENDER_CONTAINERS:
            return
        try:
            loc = _parse_transform(node.attrib.get("transform", ""))
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
            return
        cur_mat = _mul(mat, loc)
        cur_hidden = hidden or _is_hidden_or_translucent(node)
        st = _parse_style(node.attrib.get("style", ""))
        cur_sw = _read_stroke_width(label, node, inh_sw, sw_errors)
        scale_x = math.hypot(cur_mat[0], cur_mat[2])
        is_wm = in_wordmark or (tag == "g" and node.attrib.get("id") == "wordmark")

        if tag == "rect" and not is_wm:
            tb = _white_tile_bbox(node, cur_mat, canvas_w, canvas_h, inh_hidden=hidden)
            if tb is not None and (tb[2] - tb[0]) < canvas_w * 0.9:
                right = tb[2] + (cur_sw * scale_x) / 2.0
                emblem_right = right if emblem_right is None else max(emblem_right, right)

        if is_wm and tag == "path":
            try:
                x0, _, x1, _ = _path_bbox(node.attrib.get("d", ""), cur_mat)
            except ValueError as exc:
                errors.append(f"{label}: wordmark path parse failed ({exc})")
            else:
                pad = (cur_sw * scale_x) / 2.0
                lo, hi = x0 - pad, x1 + pad
                wordmark_left = lo if wordmark_left is None else min(wordmark_left, lo)
                wordmark_right = hi if wordmark_right is None else max(wordmark_right, hi)
        elif tag in ("text", "tspan") and "x" in node.attrib:
            anchor = (st.get("text-anchor") or node.attrib.get("text-anchor", "start")).strip().lower()
            if anchor not in ("start", ""):
                errors.append(f"{label}: unsupported <{tag} text-anchor={anchor!r}>")
            x_tok = (node.attrib.get("x") or "0").strip().split()[0]
            try:
                tx, _ = _apply(cur_mat, _parse_num(x_tok), 0.0)
            except ValueError:
                errors.append(f"{label}: invalid <{tag} x={node.attrib.get('x')!r}>")
            else:
                if tx >= canvas_w:
                    errors.append(f"{label}: <{tag}> starts outside canvas ({tx:.2f} >= {canvas_w:.2f})")
                wordmark_left = tx if wordmark_left is None else min(wordmark_left, tx)

        for ch in node:
            walk(ch, cur_mat, is_wm, cur_sw, cur_hidden)

    walk(root, IDENTITY, False, 0.0, False)

    if emblem_right is None or wordmark_left is None:
        errors.append(f"{label}: could not determine lockup emblem/wordmark bounds")
    else:
        gap = wordmark_left - emblem_right
        if gap <= 0:
            errors.append(
                f"{label}: lockup overlap gap={gap:.2f}px "
                f"(emblem_right={emblem_right:.2f}, wordmark_left={wordmark_left:.2f})"
            )
    if wordmark_right is not None and wordmark_right > canvas_w:
        errors.append(f"{label}: wordmark overflows canvas ({wordmark_right:.2f} > {canvas_w:.2f})")
    return errors


_SVG_FORBIDDEN_URI_RE = re.compile(r"(?:https?://|//|data:|javascript:|vbscript:|file:|ftp:|url\s*\(|expression\s*\()", re.I)
_CSS_BAD_RE = re.compile(r"(?:@import|https?://|//|data:|javascript:|vbscript:|file:|ftp:|expression\s*\(|\\)", re.I)
_NON_XML_PI_RE = re.compile(r"<\?(?!xml(?:\s|\?))", re.I)
_SVG_ROOT_TAG = "{http://www.w3.org/2000/svg}svg"
_DELIM_OPEN_FOR = {")": "(", "]": "[", "}": "{"}
_FONT_FAMILY_ITEM_RE = re.compile(r"^(?:'[^'\r\n\f]+'|" + r'"[^"\r\n\f]+"' + r"|[A-Za-z0-9_-]+(?:\s+[A-Za-z0-9_-]+)*)$")
_JETBRAINS_MONO_RE = re.compile(r"^(?:'JetBrains Mono'|\"JetBrains Mono\")$")


_FONT_FACE_SRC_RE = re.compile(
    r"^url\(\s*(?:'(\./[^']+)'|\"(\./[^\"]+)\"|(\./[^)\s\"']+))\s*\)\s+format\(\s*(?:'woff2'|\"woff2\")\s*\)$",
    re.I,
)
_AT_CONDITIONAL_RE = re.compile(r"^@(?:media|supports|container|layer)\b", re.I)


def _is_unquoted_url_open(s: str, paren_idx: int) -> bool:
    if paren_idx < 3 or s[paren_idx - 3 : paren_idx].lower() != "url":
        return False
    if paren_idx > 3 and (s[paren_idx - 4].isalnum() or s[paren_idx - 4] in ("_", "-")):
        return False
    j = paren_idx + 1
    while j < len(s) and s[j].isspace():
        j += 1
    return j >= len(s) or s[j] not in ("'", '"')


def _strip_css_comments(css: str) -> tuple[str, list[str]]:
    """Strip CSS comments while preserving quoted strings and failing closed on syntax errors."""
    out: list[str] = []
    errors: list[str] = []
    quote: str | None = None
    in_unquoted_url = False
    i = 0
    n = len(css)
    while i < n:
        ch = css[i]
        if in_unquoted_url:
            if ch == "\\" and i + 1 < n:
                step = 3 if css[i + 1] == "\r" and i + 2 < n and css[i + 2] == "\n" else 2
                out.append(css[i : i + step])
                i += step
                continue
            if ch == ")":
                in_unquoted_url = False
            out.append(ch)
            i += 1
            continue
        if quote is not None:
            if ch in ("\n", "\r", "\f"):
                errors.append("unterminated CSS string literal")
                quote = None
                out.append(ch)
                i += 1
                continue
            if ch == "\\" and i + 1 < n:
                step = 3 if css[i + 1] == "\r" and i + 2 < n and css[i + 2] == "\n" else 2
                out.append(css[i : i + step])
                i += step
                continue
            if ch == quote:
                quote = None
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and css[i + 1] == "*":
            end = css.find("*/", i + 2)
            if end == -1:
                errors.append("unterminated CSS comment")
                break
            out.append(" ")
            i = end + 2
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "(" and _is_unquoted_url_open(css, i):
            in_unquoted_url = True
        out.append(ch)
        i += 1
    if quote is not None:
        errors.append("unterminated CSS string literal")
    if in_unquoted_url:
        errors.append("unterminated CSS url()")
    return "".join(out), errors


def _split_css_top_level(text: str, sep: str) -> tuple[list[str], list[str]]:
    """Split CSS text on sep strictly at top-level using a delimiter stack (no clamping)."""
    parts: list[str] = []
    errors: list[str] = []
    stack: list[str] = []
    quote: str | None = None
    in_unquoted_url = False
    start = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_unquoted_url:
            if ch == "\\" and i + 1 < n:
                i += 3 if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n" else 2
                continue
            if ch == ")":
                if not stack or stack[-1] != "(":
                    errors.append("unbalanced CSS delimiter ')'")
                    return parts, errors
                stack.pop()
                in_unquoted_url = False
            elif ch == "(":
                errors.append("unexpected '(' inside unquoted CSS url()")
                return parts, errors
            i += 1
            continue
        if quote is not None:
            if ch in ("\n", "\r", "\f"):
                errors.append("unterminated CSS string literal")
                return parts, errors
            if ch == "\\" and i + 1 < n:
                i += 3 if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n" else 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "(" and _is_unquoted_url_open(text, i):
            stack.append("(")
            in_unquoted_url = True
        elif ch in ("(", "[", "{"):
            stack.append(ch)
        elif ch in (")", "]", "}"):
            if not stack or stack[-1] != _DELIM_OPEN_FOR[ch]:
                errors.append(f"unbalanced CSS delimiter {ch!r}")
                return parts, errors
            stack.pop()
        elif ch == sep and not stack:
            parts.append(text[start:i])
            start = i + 1
        i += 1
    if quote is not None:
        errors.append("unterminated CSS string literal")
    if in_unquoted_url:
        errors.append("unterminated CSS url()")
    if stack:
        errors.append(f"unclosed CSS delimiter {stack[-1]!r}")
    parts.append(text[start:])
    return parts, errors


def _parse_css_declaration(raw: str) -> tuple[tuple[str, str] | None, list[str]]:
    s = raw.strip()
    if not s:
        return None, []
    parts, errs = _split_css_top_level(s, ":")
    if errs:
        return None, errs
    if len(parts) < 2:
        return None, [f"malformed CSS declaration {s!r}"]
    prop = parts[0].strip()
    val = ":".join(parts[1:]).strip()
    if not prop:
        return None, [f"empty CSS property in {s!r}"]
    return (prop, val), []


def _split_css_important(val: str) -> tuple[str, bool, list[str]]:
    """Strip a top-level trailing '!important' flag without matching inside quotes/parens."""
    stack: list[str] = []
    quote: str | None = None
    in_unquoted_url = False
    last_bang = -1
    i = 0
    n = len(val)
    while i < n:
        ch = val[i]
        if in_unquoted_url:
            if ch == "\\" and i + 1 < n:
                i += 3 if val[i + 1] == "\r" and i + 2 < n and val[i + 2] == "\n" else 2
                continue
            if ch == ")":
                if not stack or stack[-1] != "(":
                    return val, False, ["unbalanced CSS delimiter ')'"]
                stack.pop()
                in_unquoted_url = False
            elif ch == "(":
                return val, False, ["unexpected '(' inside unquoted CSS url()"]
            i += 1
            continue
        if quote is not None:
            if ch in ("\n", "\r", "\f"):
                return val, False, ["unterminated CSS string literal"]
            if ch == "\\" and i + 1 < n:
                i += 3 if val[i + 1] == "\r" and i + 2 < n and val[i + 2] == "\n" else 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "(" and _is_unquoted_url_open(val, i):
            stack.append("(")
            in_unquoted_url = True
        elif ch in ("(", "[", "{"):
            stack.append(ch)
        elif ch in (")", "]", "}"):
            if not stack or stack[-1] != _DELIM_OPEN_FOR[ch]:
                return val, False, [f"unbalanced CSS delimiter {ch!r}"]
            stack.pop()
        elif ch == "!" and not stack:
            last_bang = i
        i += 1
    if quote is not None:
        return val, False, ["unterminated CSS string literal"]
    if in_unquoted_url:
        return val, False, ["unterminated CSS url()"]
    if stack:
        return val, False, [f"unclosed CSS delimiter {stack[-1]!r}"]
    if last_bang != -1 and val[last_bang + 1 :].strip(_CSS_WS_CHARS).lower() == "important":
        return val[:last_bang].strip(_CSS_WS_CHARS), True, []
    return val.strip(_CSS_WS_CHARS), False, []


def _is_valid_jetbrains_mono_value(val: str) -> bool:
    parts, errs = _split_css_top_level(val, ",")
    if errs or not parts:
        return False
    stripped = [p.strip() for p in parts]
    if not _JETBRAINS_MONO_RE.match(stripped[0]):
        return False
    return all(_FONT_FAMILY_ITEM_RE.match(p) for p in stripped[1:])


def _scan_caliber_css(css_stripped: str) -> tuple[list[str], str, list[str]]:
    """Scan comment-stripped CSS with a strict delimiter stack.

    Returns (font_face_bodies, outside_font_face_css, errors).
    """
    errors: list[str] = []
    font_face_bodies: list[str] = []
    outside_parts: list[str] = []
    delim_stack: list[str] = []
    frame_stack: list[dict[str, object]] = []
    quote: str | None = None
    in_unquoted_url = False
    seg_start = 0
    outside_cursor = 0
    winning_mono: tuple[str, bool] | None = None
    other_mono_decls: list[tuple[str, bool, bool]] = []

    def check_decl(raw: str) -> None:
        nonlocal winning_mono
        if not frame_stack:
            return
        parsed, d_errs = _parse_css_declaration(raw)
        if d_errs:
            errors.extend(d_errs)
            return
        if parsed is None:
            return
        prop, raw_val = parsed
        if prop != "--caliber-font-mono":
            return
        val, important, imp_errs = _split_css_important(raw_val)
        if imp_errs:
            errors.extend(imp_errs)
            return
        top = frame_stack[-1]
        if top["is_exact_top_level_root"]:
            if winning_mono is None or important or not winning_mono[1]:
                winning_mono = (val, important)
        else:
            other_mono_decls.append((val, important, bool(top["is_only_root"])))

    i = 0
    n = len(css_stripped)
    while i < n:
        ch = css_stripped[i]
        if in_unquoted_url:
            if ch == "\\" and i + 1 < n:
                i += 3 if css_stripped[i + 1] == "\r" and i + 2 < n and css_stripped[i + 2] == "\n" else 2
                continue
            if ch == ")":
                if not delim_stack or delim_stack[-1] != "(":
                    errors.append("unbalanced CSS delimiter ')'")
                    return font_face_bodies, "".join(outside_parts), errors
                delim_stack.pop()
                in_unquoted_url = False
            elif ch == "(":
                errors.append("unexpected '(' inside unquoted CSS url()")
                return font_face_bodies, "".join(outside_parts), errors
            i += 1
            continue
        if quote is not None:
            if ch in ("\n", "\r", "\f"):
                errors.append("unterminated CSS string literal")
                return font_face_bodies, "".join(outside_parts), errors
            if ch == "\\" and i + 1 < n:
                i += 3 if css_stripped[i + 1] == "\r" and i + 2 < n and css_stripped[i + 2] == "\n" else 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "(" and _is_unquoted_url_open(css_stripped, i):
            delim_stack.append("(")
            in_unquoted_url = True
        elif ch in ("(", "["):
            delim_stack.append(ch)
        elif ch in (")", "]"):
            if not delim_stack or delim_stack[-1] != _DELIM_OPEN_FOR[ch]:
                errors.append(f"unbalanced CSS delimiter {ch!r}")
                return font_face_bodies, "".join(outside_parts), errors
            delim_stack.pop()
        elif ch == "{":
            if delim_stack and delim_stack[-1] != "{":
                errors.append(f"unexpected '{{' inside unclosed {delim_stack[-1]!r}")
                return font_face_bodies, "".join(outside_parts), errors
            sel = css_stripped[seg_start:i].strip()
            is_ff = sel.lower() == "@font-face"
            if is_ff and frame_stack:
                errors.append("@font-face must be top-level")
            is_at_conditional = bool(_AT_CONDITIONAL_RE.match(sel))
            is_exact_root = False
            is_only_root = False
            if not sel.startswith("@"):
                sel_parts, s_errs = _split_css_top_level(sel, ",")
                if s_errs:
                    errors.extend(s_errs)
                elif sel_parts and all(p.strip().lower() == ":root" for p in sel_parts):
                    is_exact_root = not frame_stack
                    is_only_root = all(bool(f["is_at_conditional"]) for f in frame_stack)
            delim_stack.append("{")
            frame_stack.append({
                "is_ff": is_ff,
                "is_at_conditional": is_at_conditional,
                "is_exact_top_level_root": is_exact_root,
                "is_only_root": is_only_root,
                "body_start": i + 1,
                "block_start": seg_start,
            })
            seg_start = i + 1
        elif ch == "}":
            if not delim_stack or delim_stack[-1] != "{":
                errors.append("unbalanced CSS delimiter '}'")
                return font_face_bodies, "".join(outside_parts), errors
            check_decl(css_stripped[seg_start:i])
            delim_stack.pop()
            frame = frame_stack.pop()
            if frame["is_ff"]:
                bstart = int(frame["block_start"])
                ystart = int(frame["body_start"])
                outside_parts.append(css_stripped[outside_cursor:bstart])
                font_face_bodies.append(css_stripped[ystart:i])
                outside_cursor = i + 1
            seg_start = i + 1
        elif ch == ";":
            if delim_stack and delim_stack[-1] == "{":
                check_decl(css_stripped[seg_start:i])
                seg_start = i + 1
            elif not delim_stack:
                seg_start = i + 1
        i += 1

    if quote is not None:
        errors.append("unterminated CSS string literal")
    if in_unquoted_url:
        errors.append("unterminated CSS url()")
    if delim_stack:
        errors.append(f"unclosed CSS delimiter {delim_stack[-1]!r}")
    outside_parts.append(css_stripped[outside_cursor:])

    if winning_mono is None:
        errors.append("missing top-level :root --caliber-font-mono declaration")
    elif not _is_valid_jetbrains_mono_value(winning_mono[0]):
        errors.append(f"--caliber-font-mono must preserve 'JetBrains Mono', got {winning_mono[0]!r}")
    else:
        for val, important, is_only_root in other_mono_decls:
            if not _is_valid_jetbrains_mono_value(val) and (not is_only_root or important or not winning_mono[1]):
                errors.append(f"--caliber-font-mono override must preserve 'JetBrains Mono', got {val!r}")
    return font_face_bodies, "".join(outside_parts), errors


def _unquote_css_string(val: str) -> str | None:
    s = val.strip()
    if len(s) >= 2 and s[0] in ("'", '"') and s[-1] == s[0]:
        q = s[0]
        inner = s[1:-1]
        i = 0
        while i < len(inner):
            if inner[i] == "\\":
                if i + 1 >= len(inner):
                    return None
                i += 2
                continue
            if inner[i] == q:
                return None
            i += 1
        return inner
    if "'" in s or '"' in s:
        return None
    return s


def _check_wide_lockup_geometry(
    label: str,
    root: ET.Element,
    canvas_w: float,
    canvas_h: float,
    expected_aria: str,
    *,
    report_stroke_errors: bool = True,
) -> list[str]:
    errors: list[str] = []
    sw_errors = errors if report_stroke_errors else None
    if canvas_h != WIDE_LOCKUP_H:
        errors.append(f"{label}: wide lockup height {canvas_h:g} != {int(WIDE_LOCKUP_H)}")
    vb_raw = (root.attrib.get("viewBox") or "").strip(_CSS_WS_CHARS)
    try:
        vb = [_parse_float(v, vb_raw) for v in _CSS_WS_COMMA_RE.split(vb_raw) if v]
    except ValueError:
        vb = []
    if len(vb) != 4 or vb[0] != 0.0 or vb[1] != 0.0 or abs(vb[2] - canvas_w) > 0.01 or abs(vb[3] - WIDE_LOCKUP_H) > 0.01:
        errors.append(f"{label}: wide lockup viewBox {vb_raw!r} != '0 0 {canvas_w:g} {int(WIDE_LOCKUP_H)}'")
    par = (root.attrib.get("preserveAspectRatio") or "").strip().lower()
    if "none" in par.split():
        errors.append(f"{label}: wide lockup must not set preserveAspectRatio containing 'none'")
    if root.attrib.get("aria-label") != expected_aria:
        errors.append(f"{label}: aria-label {root.attrib.get('aria-label')!r} != {expected_aria!r}")
    if len(root) != 2 or any(ch.tag.rsplit("}", 1)[-1] != "g" for ch in root):
        return errors + [f"{label}: expected exactly 2 <g> children (emblem + wordmark)"]
    groups = list(root)
    root_sw = _read_stroke_width(label, root, 0.0, sw_errors)
    if _is_hidden_or_translucent(groups[0]):
        return errors + [f"{label}: missing or hidden squircle tile <rect>"]
    tile_right: float | None = None
    found_squircle = False

    def walk_emblem(node: ET.Element, mat: Matrix, inh_sw: float) -> None:
        nonlocal tile_right, found_squircle
        tag = node.tag.rsplit("}", 1)[-1]
        if tag in _NON_PAINT_TAGS or tag.lower() in _NON_RENDER_CONTAINERS or _is_hidden_or_translucent(node):
            return
        try:
            cur_mat = _mul(mat, _parse_transform(node.attrib.get("transform", "")))
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
            return
        cur_sw = _read_stroke_width(label, node, inh_sw, sw_errors)
        if tag == "rect":
            try:
                tx0, ty0, tx1, ty1 = _rect_bbox(node, cur_mat, canvas_w, canvas_h)
            except ValueError as exc:
                errors.append(f"{label}: tile bbox error ({exc})")
            else:
                if (tx1 - tx0) >= 100.0 and (ty1 - ty0) >= 100.0:
                    found_squircle = True
                right = tx1 + (cur_sw * math.hypot(cur_mat[0], cur_mat[2])) / 2.0
                tile_right = right if tile_right is None else max(tile_right, right)
        for ch in node:
            walk_emblem(ch, cur_mat, cur_sw)

    walk_emblem(groups[0], IDENTITY, root_sw)
    if not found_squircle or tile_right is None:
        return errors + [f"{label}: missing or hidden squircle tile <rect>"]

    if _is_hidden_or_translucent(groups[1]):
        return errors + [f"{label}: missing or hidden wordmark <path>"]
    wm_left = wm_right = wm_top = wm_bot = None
    saw_wm_path = False

    def walk_wordmark(node: ET.Element, mat: Matrix, inh_sw: float) -> None:
        nonlocal wm_left, wm_right, wm_top, wm_bot, saw_wm_path
        tag = node.tag.rsplit("}", 1)[-1]
        if tag in _NON_PAINT_TAGS or tag.lower() in _NON_RENDER_CONTAINERS or _is_hidden_or_translucent(node):
            return
        try:
            cur_mat = _mul(mat, _parse_transform(node.attrib.get("transform", "")))
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
            return
        cur_sw = _read_stroke_width(label, node, inh_sw, sw_errors)
        if tag == "path":
            saw_wm_path = True
            try:
                x0, y0, x1, y1 = _path_bbox(node.attrib.get("d", ""), cur_mat)
            except ValueError as exc:
                errors.append(f"{label}: wordmark path parse failed ({exc})")
            else:
                pad_x = (cur_sw * math.hypot(cur_mat[0], cur_mat[2])) / 2.0
                pad_y = (cur_sw * math.hypot(cur_mat[1], cur_mat[3])) / 2.0
                x0, x1, y0, y1 = x0 - pad_x, x1 + pad_x, y0 - pad_y, y1 + pad_y
                wm_left = x0 if wm_left is None else min(wm_left, x0)
                wm_right = x1 if wm_right is None else max(wm_right, x1)
                wm_top = y0 if wm_top is None else min(wm_top, y0)
                wm_bot = y1 if wm_bot is None else max(wm_bot, y1)
        for ch in node:
            walk_wordmark(ch, cur_mat, cur_sw)

    walk_wordmark(groups[1], IDENTITY, root_sw)
    if not saw_wm_path:
        return errors + [f"{label}: missing or hidden wordmark <path>"]
    if wm_left is None or wm_right is None or wm_top is None or wm_bot is None:
        errors.append(f"{label}: could not determine wordmark bounds")
    else:
        gap = wm_left - tile_right
        if gap < 67.2:
            errors.append(f"{label}: wide lockup optical gap={gap:.2f}px < 67.2px (0.35H)")
        if wm_right > canvas_w or wm_top < 0.0 or wm_bot > canvas_h:
            errors.append(f"{label}: wordmark overflows canvas (x_max={wm_right:.2f}/{canvas_w:.2f}, y=[{wm_top:.1f},{wm_bot:.1f}]/{canvas_h:.1f})")
    return errors


def _check_svg_space_separated_names(label: str, root: ET.Element) -> list[str]:
    errors: list[str] = []
    seen: set[str] = set()
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1].lower()
        candidates: list[str] = []
        aria = el.attrib.get("aria-label")
        if aria:
            candidates.append(aria)
        if tag in ("title", "desc"):
            txt = "".join(el.itertext())
            if txt:
                candidates.append(txt)
        for text in candidates:
            for m in _JOINED_CHAOS_PRODUCT_RE.finditer(text):
                bad = m.group(0)
                if bad not in seen:
                    seen.add(bad)
                    errors.append(f"{label}: non-canonical joined Chaos product name {bad!r} (use Space-Separated Title Case)")
    return errors


def _check_chaos_vr_emblem(label: str, svg_name: str, root: ET.Element, canvas_w: float, canvas_h: float) -> list[str]:
    errors: list[str] = []
    if root.attrib.get("data-product") != "chaos-vr":
        errors.append(f'{label}: missing data-product="chaos-vr"')
    root_st = _parse_style(root.attrib.get("style", ""))
    root_fill = root_st.get("fill") or root.attrib.get("fill", "")
    if svg_name in CHAOS_VR_LOCKUP_SVGS:
        if not list(root) or root[0].tag.rsplit("}", 1)[-1] != "g":
            return errors + [f"{label}: missing Chaos VR emblem <g>"]
        emblem_g = root[0]
        if _is_hidden_or_translucent(emblem_g):
            return errors + [f"{label}: Chaos VR emblem <g> is hidden or translucent"]
        try:
            emblem_tf = _parse_transform(emblem_g.attrib.get("transform", ""))
        except ValueError as exc:
            return errors + [f"{label}: invalid Chaos VR emblem <g> transform ({exc})"]
        exp_lockup_tf: Matrix = (0.1875, 0.0, 0.0, 0.1875, 24.0, 24.0)
        if any(abs(a - b) > 1e-4 for a, b in zip(emblem_tf, exp_lockup_tf)):
            errors.append(
                f"{label}: Chaos VR lockup emblem <g> transform {emblem_g.attrib.get('transform', '')!r} "
                f"!= 'translate(24,24) scale(0.1875)'"
            )
        container = emblem_g
        st_g = _parse_style(emblem_g.attrib.get("style", ""))
        base_fill = st_g.get("fill") or emblem_g.attrib.get("fill", root_fill)
        adaptive_mat = _parse_transform("translate(18,18) scale(0.0703125)")
    else:
        vb_raw = (root.attrib.get("viewBox") or "").strip(_CSS_WS_CHARS)
        try:
            vb = [_parse_float(v, vb_raw) for v in _CSS_WS_COMMA_RE.split(vb_raw) if v]
        except ValueError:
            vb = []
        if len(vb) != 4 or vb[0] != 0.0 or vb[1] != 0.0 or abs(vb[2] - canvas_w) > 0.01 or abs(vb[3] - canvas_h) > 0.01:
            errors.append(f"{label}: Chaos VR viewBox {vb_raw!r} != '0 0 {canvas_w:g} {canvas_h:g}'")
        if root.attrib.get("data-adaptive-layer") != "72dp":
            errors.append(f'{label}: missing data-adaptive-layer="72dp"')
        tf_raw = (root.attrib.get("data-adaptive-transform") or "").strip()
        if not tf_raw:
            return errors + [f"{label}: missing data-adaptive-transform"]
        try:
            adaptive_mat = _parse_transform(tf_raw)
        except ValueError as exc:
            return errors + [f"{label}: invalid data-adaptive-transform ({exc})"]
        exp_scale = 72.0 / canvas_w
        cx, cy = _apply(adaptive_mat, canvas_w / 2.0, canvas_h / 2.0)
        if (
            abs(adaptive_mat[0] - exp_scale) > 1e-4
            or abs(adaptive_mat[1]) > 1e-4
            or abs(adaptive_mat[2]) > 1e-4
            or abs(adaptive_mat[3] - exp_scale) > 1e-4
            or abs(cx - CHAOS_VR_ADAPTIVE_CENTER_DP) > 0.05
            or abs(cy - CHAOS_VR_ADAPTIVE_CENTER_DP) > 0.05
        ):
            errors.append(f"{label}: data-adaptive-transform {tf_raw!r} does not map canvas onto 72dp centered in 108dp")
        container = root
        base_fill = root_fill

    found_hexes: set[str] = set()
    visible_paths = 0
    max_r = 0.0

    def walk_emblem(node: ET.Element, mat: Matrix, inh_fill: str) -> None:
        nonlocal visible_paths, max_r
        tag = node.tag.rsplit("}", 1)[-1]
        if tag in _NON_PAINT_TAGS or tag.lower() in _NON_RENDER_CONTAINERS or _is_hidden_or_translucent(node):
            return
        try:
            cur_mat = _mul(mat, _parse_transform(node.attrib.get("transform", "")))
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
            return
        st = _parse_style(node.attrib.get("style", ""))
        cur_fill = st.get("fill") or node.attrib.get("fill", inh_fill)
        if tag == "path":
            pairs, _ = _normalize_colors_with_alpha(cur_fill)
            vis_cols = [col for col, alpha in pairs if alpha > 0.0]
            if vis_cols:
                visible_paths += 1
                found_hexes.update(vis_cols)
                try:
                    pts = _path_points(node.attrib.get("d", ""), cur_mat)
                except ValueError as exc:
                    errors.append(f"{label}: Chaos VR emblem path parse failed ({exc})")
                else:
                    for px, py in pts:
                        r = math.hypot(px - CHAOS_VR_ADAPTIVE_CENTER_DP, py - CHAOS_VR_ADAPTIVE_CENTER_DP)
                        if r > max_r:
                            max_r = r
        for ch in node:
            walk_emblem(ch, cur_mat, cur_fill)

    for child in container:
        walk_emblem(child, adaptive_mat, base_fill)

    if visible_paths == 0:
        return errors + [f"{label}: Chaos VR emblem has no visible <path> elements"]

    for req_hx in CHAOS_VR_REQUIRED_HEXES:
        if req_hx not in found_hexes:
            errors.append(f"{label}: Chaos VR Voxel Emerald emblem missing required color {req_hx}")
    if max_r < CHAOS_VR_MIN_BOLD_RADIUS_DP or max_r > CHAOS_VR_MAX_ALLOWED_RADIUS_DP:
        errors.append(
            f"{label}: Chaos VR adaptive max_r={max_r:.2f}dp outside "
            f"[{CHAOS_VR_MIN_BOLD_RADIUS_DP:.1f}, {CHAOS_VR_MAX_ALLOWED_RADIUS_DP:.1f}]dp"
        )
    return errors


def _check_caliber_svg_safety(label: str, raw_text: str, root: ET.Element) -> list[str]:
    errors: list[str] = []
    if root.tag != _SVG_ROOT_TAG:
        errors.append(f"{label}: root tag {root.tag!r} != {_SVG_ROOT_TAG!r}")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", raw_text, re.I):
        errors.append(f"{label}: forbidden DOCTYPE/ENTITY declaration")
    if _NON_XML_PI_RE.search(raw_text):
        errors.append(f"{label}: forbidden XML processing instruction")
    if "automa-test" in raw_text.casefold():
        errors.append(f"{label}: forbidden legacy AUTOMA-TEST string")
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1].lower()
        if tag in _SVG_FORBIDDEN_TAGS:
            errors.append(f"{label}: forbidden SVG tag <{tag}>")
        for attr, val in el.attrib.items():
            aname = attr.rsplit("}", 1)[-1].lower()
            if aname.startswith("on") or aname in ("href", "base"):
                errors.append(f"{label}: forbidden SVG attribute {attr!r}")
            if _SVG_FORBIDDEN_URI_RE.search(val):
                errors.append(f"{label}: forbidden URI/function in attribute {attr!r}")
        if tag == "path":
            bad = {c for c in re.findall(r"[A-Za-z]", el.attrib.get("d", "")) if c not in "MLHVZ"}
            if bad:
                errors.append(f"{label}: non-uppercase-MLHVZ path commands {sorted(bad)}")
    return errors


def _check_caliber_fonts(root: Path, assets: Path) -> list[str]:
    errors: list[str] = []
    fonts_dir = assets / "fonts"
    if fonts_dir.is_symlink() or not fonts_dir.is_dir() or not fonts_dir.resolve().is_relative_to(root):
        return ["profile/assets/fonts: missing, symlink, or escapes repo root"]
    expected_entries = set(CALIBER_FONTS_EXPECTED) | set(CALIBER_TTFS_EXPECTED) | {"caliber-duo.css", "caliber-duo-font-manifest.json"}
    extra_entries = sorted(p.name for p in fonts_dir.iterdir() if p.name not in expected_entries)
    if extra_entries:
        errors.append(f"profile/assets/fonts: unexpected extra files {extra_entries}")
    manifest_raw, m_err = _read_contained_bytes(fonts_dir / "caliber-duo-font-manifest.json", root, "profile/assets/fonts/caliber-duo-font-manifest.json")
    if m_err is not None or manifest_raw is None:
        return errors + [m_err or "profile/assets/fonts/caliber-duo-font-manifest.json: missing"]
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return errors + [f"profile/assets/fonts/caliber-duo-font-manifest.json: unreadable ({exc})"]
    if not isinstance(manifest, dict):
        return errors + ["profile/assets/fonts/caliber-duo-font-manifest.json: root must be a JSON object"]
    if manifest.get("schema") != EXPECTED_MANIFEST_SCHEMA:
        errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: schema {manifest.get('schema')!r} != {EXPECTED_MANIFEST_SCHEMA!r}")
    if manifest.get("version") != EXPECTED_MANIFEST_VERSION:
        errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: version {manifest.get('version')!r} != {EXPECTED_MANIFEST_VERSION!r}")
    if manifest.get("fontSuiteId") != EXPECTED_FONT_SUITE_ID:
        errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: fontSuiteId {manifest.get('fontSuiteId')!r} != {EXPECTED_FONT_SUITE_ID!r}")
    if "pendingUpstream" in manifest:
        errors.append("profile/assets/fonts/caliber-duo-font-manifest.json: unexpected pendingUpstream section after full v1.0.0 sync")
    fonts_list = manifest.get("fonts")
    if not isinstance(fonts_list, list):
        errors.append("profile/assets/fonts/caliber-duo-font-manifest.json: fonts must be a JSON array")
        fonts_list = []
    by_file: dict[str, dict[str, object]] = {}
    ttfs_by_file: dict[str, dict[str, object]] = {}
    for idx, entry in enumerate(fonts_list):
        if not isinstance(entry, dict):
            errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: fonts[{idx}] must be an object")
            continue
        w = entry.get("woff2")
        t = entry.get("ttf")
        if not isinstance(w, dict) or not isinstance(w.get("file"), str):
            errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: fonts[{idx}] missing valid woff2.file")
            continue
        if not isinstance(t, dict) or not isinstance(t.get("file"), str):
            errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: fonts[{idx}] missing valid ttf.file")
            continue
        wfile = w["file"]
        tfile = t["file"]
        spec = CALIBER_FONT_SPECS.get(wfile)
        if spec is None:
            errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: unexpected non-canonical font entry {wfile!r}")
            continue
        exp_family, exp_style, exp_weight, exp_ttf = spec
        if tfile != exp_ttf:
            errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: font entry {wfile!r} pairs with non-canonical ttf {tfile!r} (expected {exp_ttf!r})")
            continue
        if entry.get("family") != exp_family or entry.get("style") != exp_style or isinstance(entry.get("weight"), bool) or not isinstance(entry.get("weight"), int) or entry.get("weight") != exp_weight:
            errors.append(
                f"profile/assets/fonts/caliber-duo-font-manifest.json: font entry {wfile!r} metadata "
                f"({entry.get('family')!r}, {entry.get('style')!r}, {entry.get('weight')!r}) != ({exp_family!r}, {exp_style!r}, {exp_weight!r})"
            )
        if wfile in by_file:
            errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: duplicate entry for {wfile}")
        else:
            by_file[wfile] = w
        if tfile in ttfs_by_file:
            errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: duplicate entry for {tfile}")
        else:
            ttfs_by_file[tfile] = t
    for fname in CALIBER_FONTS_EXPECTED:
        data, f_err = _read_contained_bytes(fonts_dir / fname, root, f"profile/assets/fonts/{fname}")
        if f_err is not None or data is None:
            errors.append(f_err or f"profile/assets/fonts/{fname}: missing")
            continue
        if len(data) < 48 or data[:4] != b"wOF2":
            errors.append(f"profile/assets/fonts/{fname}: invalid WOFF2 magic/length")
            continue
        hdr_len = struct.unpack(">I", data[8:12])[0]
        if hdr_len != len(data):
            errors.append(f"profile/assets/fonts/{fname}: WOFF2 header length {hdr_len} != {len(data)}")
        meta = by_file.get(fname)
        if not meta:
            errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: missing entry for {fname}")
            continue
        mbytes = meta.get("bytes")
        if isinstance(mbytes, bool) or not isinstance(mbytes, int) or mbytes != len(data):
            errors.append(f"profile/assets/fonts/{fname}: byte count {len(data)} != manifest {mbytes!r}")
        got_sha = hashlib.sha256(data).hexdigest()
        if meta.get("sha256") != got_sha:
            errors.append(f"profile/assets/fonts/{fname}: sha256 {got_sha[:12]} != manifest {str(meta.get('sha256'))[:12]}")
    for fname in CALIBER_TTFS_EXPECTED:
        data, f_err = _read_contained_bytes(fonts_dir / fname, root, f"profile/assets/fonts/{fname}")
        if f_err is not None or data is None:
            errors.append(f_err or f"profile/assets/fonts/{fname}: missing")
            continue
        if len(data) < 12 or data[:4] != b"\x00\x01\x00\x00":
            errors.append(f"profile/assets/fonts/{fname}: invalid TTF sfnt magic/length")
            continue
        meta = ttfs_by_file.get(fname)
        if not meta:
            errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: missing entry for {fname}")
            continue
        mbytes = meta.get("bytes")
        if isinstance(mbytes, bool) or not isinstance(mbytes, int) or mbytes != len(data):
            errors.append(f"profile/assets/fonts/{fname}: byte count {len(data)} != manifest {mbytes!r}")
        got_sha = hashlib.sha256(data).hexdigest()
        if meta.get("sha256") != got_sha:
            errors.append(f"profile/assets/fonts/{fname}: sha256 {got_sha[:12]} != manifest {str(meta.get('sha256'))[:12]}")
    css_raw, c_err = _read_contained_bytes(fonts_dir / "caliber-duo.css", root, "profile/assets/fonts/caliber-duo.css")
    if c_err is not None or css_raw is None:
        errors.append(c_err or "profile/assets/fonts/caliber-duo.css: missing")
    else:
        try:
            css_text = css_raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"profile/assets/fonts/caliber-duo.css: invalid UTF-8 ({exc})")
        else:
            css, strip_errs = _strip_css_comments(css_text)
            errors.extend(f"profile/assets/fonts/caliber-duo.css: {se}" for se in strip_errs)
            if _CSS_BAD_RE.search(css):
                errors.append("profile/assets/fonts/caliber-duo.css: forbidden @import, external/active URI, or escape")
            if "automa-test" in css.casefold():
                errors.append("profile/assets/fonts/caliber-duo.css: forbidden legacy AUTOMA-TEST string")
            errors.extend(_scan_text_legacy_hexes("profile/assets/fonts/caliber-duo.css", css))
            css_cols, css_c_errs = _normalize_colors(css)
            errors.extend(f"profile/assets/fonts/caliber-duo.css: {ce}" for ce in css_c_errs)
            for hx in css_cols:
                if hx in BANNED_LEGACY_HEXES:
                    errors.append(f"profile/assets/fonts/caliber-duo.css: contains banned legacy hex {hx}")
            blocks, outside_ff, scan_errs = _scan_caliber_css(css)
            errors.extend(f"profile/assets/fonts/caliber-duo.css: {se}" for se in scan_errs)
            if _CSS_URL_RE.search(outside_ff):
                errors.append("profile/assets/fonts/caliber-duo.css: url() forbidden outside @font-face")
            block_urls: list[str] = []
            for blk in blocks:
                found = [next(g for g in m.groups() if g is not None) for m in _CSS_URL_RE.finditer(blk)]
                if len(found) != 1:
                    errors.append(f"profile/assets/fonts/caliber-duo.css: @font-face must declare exactly 1 url(), got {found}")
                    continue
                url_val = found[0]
                block_urls.append(url_val)
                raw_decls, d_errs = _split_css_top_level(blk, ";")
                if d_errs:
                    errors.extend(f"profile/assets/fonts/caliber-duo.css: {de}" for de in d_errs)
                    continue
                descs: dict[str, str] = {}
                for rd in raw_decls:
                    parsed, p_errs = _parse_css_declaration(rd)
                    if p_errs:
                        errors.extend(f"profile/assets/fonts/caliber-duo.css: {pe}" for pe in p_errs)
                        continue
                    if parsed is None:
                        continue
                    k, v = parsed[0].lower(), parsed[1]
                    if k in ("font-family", "font-weight", "font-style", "src") and k in descs:
                        errors.append(f"profile/assets/fonts/caliber-duo.css: duplicate @font-face descriptor {k!r}")
                    descs[k] = v
                src_match = _FONT_FACE_SRC_RE.match(descs.get("src", "").strip())
                src_url = next((g for g in src_match.groups() if g is not None), "") if src_match else ""
                if not src_match or src_url != url_val:
                    errors.append(f"profile/assets/fonts/caliber-duo.css: @font-face src must be url('./<font>.woff2') format('woff2'), got {descs.get('src')!r}")
                fname = url_val[2:] if url_val.startswith("./") else ""
                spec = CALIBER_FONT_SPECS.get(fname)
                if spec is None:
                    errors.append(f"profile/assets/fonts/caliber-duo.css: non-canonical @font-face url {url_val!r}")
                else:
                    exp_family, _, exp_weight, _ = spec
                    got_family = _unquote_css_string(descs.get("font-family", ""))
                    if got_family != exp_family or descs.get("font-weight", "").strip() != str(exp_weight) or descs.get("font-style", "").strip().lower() != "normal":
                        errors.append(
                            f"profile/assets/fonts/caliber-duo.css: @font-face {url_val!r} descriptor mismatch "
                            f"(family={got_family!r}, weight={descs.get('font-weight')!r}, style={descs.get('font-style')!r})"
                        )
            expected_urls = sorted(f"./{f}" for f in CALIBER_FONTS_EXPECTED)
            if len(blocks) != len(CALIBER_FONTS_EXPECTED) or sorted(block_urls) != expected_urls:
                errors.append(f"profile/assets/fonts/caliber-duo.css: @font-face urls {sorted(block_urls)} != {expected_urls}")
    return errors


def _validate_png_bytes(data: bytes) -> tuple[tuple[int, int], str]:
    if len(data) < 33 or data[:8] != PNG_SIG:
        raise ValueError("invalid PNG signature/length")
    pos = 8
    dims: tuple[int, int] | None = None
    idat_parts: list[bytes] = []
    idat_closed = False
    saw_iend = False
    while pos < len(data):
        if pos + 12 > len(data):
            raise ValueError("truncated PNG chunk")
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cdata_start = pos + 8
        cdata_end = cdata_start + length
        if cdata_end + 4 > len(data):
            raise ValueError(f"truncated PNG chunk {ctype!r}")
        cdata = data[cdata_start:cdata_end]
        expected_crc = struct.unpack(">I", data[cdata_end : cdata_end + 4])[0]
        actual_crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise ValueError(f"CRC mismatch in PNG chunk {ctype!r}")
        if pos == 8:
            if ctype != b"IHDR" or length != 13:
                raise ValueError("first PNG chunk must be 13-byte IHDR")
            w, h = struct.unpack(">II", cdata[:8])
            if w == 0 or h == 0:
                raise ValueError(f"invalid PNG dimensions {w}x{h}")
            if w * h > _PNG_MAX_PIXELS:
                raise ValueError(f"PNG pixel count {w * h} exceeds safety limit {_PNG_MAX_PIXELS}")
            dims = (w, h)
        elif ctype == b"IHDR":
            raise ValueError("duplicate IHDR chunk")
        elif ctype == b"IDAT":
            if idat_closed:
                raise ValueError("non-contiguous IDAT chunks")
            idat_parts.append(cdata)
        else:
            if idat_parts:
                idat_closed = True
            if ctype == b"IEND":
                if length != 0:
                    raise ValueError("non-empty IEND chunk")
                saw_iend = True
                pos = cdata_end + 4
                break
        pos = cdata_end + 4
    if dims is None or not idat_parts or not saw_iend or pos != len(data):
        raise ValueError("incomplete or trailing data in PNG stream")
    max_decompressed = dims[0] * dims[1] * 8 + dims[1] + 1
    try:
        decomp = zlib.decompressobj()
        raw_idat = decomp.decompress(b"".join(idat_parts), max_decompressed)
        if not raw_idat:
            raise ValueError("empty decompressed IDAT payload")
        if decomp.unconsumed_tail or not decomp.eof:
            raise ValueError("decompressed IDAT payload exceeds safety limit or is incomplete")
    except zlib.error as exc:
        raise ValueError(f"corrupt IDAT zlib stream ({exc})") from exc
    return dims, hashlib.sha256(data).hexdigest()


def _validate_png(path: Path) -> tuple[tuple[int, int], str]:
    return _validate_png_bytes(path.read_bytes())


def _check_png_banned_hexes(data: bytes) -> list[str]:
    """Decode non-interlaced 8-bit PNG pixels and return any exact matches in BANNED_LEGACY_HEXES."""
    if len(data) < 33 or data[:8] != PNG_SIG:
        raise ValueError("invalid PNG signature/length for pixel scan")
    digest = hashlib.sha256(data).hexdigest()
    cached = _PNG_BANNED_HEX_CACHE.get(digest)
    if cached is not None:
        return list(cached)

    pos = 8
    ihdr: tuple[int, int, int, int, int, int, int] | None = None
    plte: bytes | None = None
    trns: bytes | None = None
    idat_parts: list[bytes] = []
    saw_iend = False
    while pos < len(data):
        if pos + 12 > len(data):
            raise ValueError("truncated PNG chunk header during pixel scan")
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cdata_start = pos + 8
        cdata_end = cdata_start + length
        if cdata_end + 4 > len(data):
            raise ValueError(f"truncated PNG chunk {ctype!r} during pixel scan")
        cdata = data[cdata_start:cdata_end]
        if ctype == b"IHDR" and length == 13:
            ihdr = struct.unpack(">IIBBBBB", cdata)
        elif ctype == b"PLTE":
            plte = cdata
        elif ctype == b"tRNS":
            trns = cdata
        elif ctype == b"IDAT":
            idat_parts.append(cdata)
        elif ctype == b"IEND":
            saw_iend = True
            break
        pos = cdata_end + 4

    if ihdr is None or not idat_parts or not saw_iend:
        raise ValueError("incomplete PNG chunks for pixel scan")
    w, h, bit_depth, color_type, compression, filter_method, interlace = ihdr
    if w == 0 or h == 0 or w * h > _PNG_MAX_PIXELS:
        raise ValueError(f"invalid or oversized PNG dimensions {w}x{h}")
    if compression != 0 or filter_method != 0 or interlace != 0:
        raise ValueError(f"unsupported PNG encoding (comp={compression}, flt={filter_method}, interlace={interlace})")
    if bit_depth != 8:
        raise ValueError(f"unsupported PNG bit depth {bit_depth} (expected 8)")
    bpp_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if color_type not in bpp_map:
        raise ValueError(f"unsupported PNG color type {color_type}")
    bpp = bpp_map[color_type]

    stride = w * bpp
    expected_len = h * (stride + 1)
    try:
        decomp = zlib.decompressobj()
        raw = decomp.decompress(b"".join(idat_parts), expected_len + 1)
    except zlib.error as exc:
        raise ValueError(f"corrupt IDAT zlib stream ({exc})") from exc
    if decomp.unconsumed_tail or not decomp.eof or len(raw) != expected_len:
        raise ValueError(f"unexpected PNG scanline stream length ({len(raw)} != {expected_len})")

    palette: list[tuple[int, int, int]] | None = None
    if color_type == 3:
        if plte is None or len(plte) % 3 != 0:
            raise ValueError("indexed PNG missing valid PLTE chunk")
        palette = [(plte[i], plte[i + 1], plte[i + 2]) for i in range(0, len(plte), 3)]

    trns_rgb: tuple[int, int, int] | None = None
    trns_gray: int | None = None
    if trns is not None:
        if color_type == 2:
            if len(trns) != 6:
                raise ValueError("invalid RGB tRNS chunk length")
            trns_rgb = struct.unpack(">HHH", trns)
        elif color_type == 0:
            if len(trns) != 2:
                raise ValueError("invalid grayscale tRNS chunk length")
            trns_gray = struct.unpack(">H", trns)[0]

    found_rgb: set[tuple[int, int, int]] = set()
    prev = bytearray(stride)
    idx = 0
    for _ in range(h):
        ftype = raw[idx]
        idx += 1
        row = bytearray(raw[idx : idx + stride])
        idx += stride
        if ftype == 0:
            pass
        elif ftype == 1:
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(bpp):
                row[i] = (row[i] + (prev[i] >> 1)) & 0xFF
            for i in range(bpp, stride):
                row[i] = (row[i] + ((row[i - bpp] + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa = abs(p - a)
                pb = abs(p - b)
                pc = abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                row[i] = (row[i] + pr) & 0xFF
        else:
            raise ValueError(f"invalid PNG filter type {ftype}")
        prev = row
        rb = bytes(row)
        if color_type == 2:
            hits = set(zip(rb[0::3], rb[1::3], rb[2::3])) & BANNED_LEGACY_RGB
            if trns_rgb is not None:
                hits.discard(trns_rgb)
            if hits:
                found_rgb.update(hits)
        elif color_type == 6:
            hits = set(zip(rb[0::4], rb[1::4], rb[2::4])) & BANNED_LEGACY_RGB
            if hits:
                for r, g, b, a in zip(rb[0::4], rb[1::4], rb[2::4], rb[3::4]):
                    if a > 0 and (r, g, b) in hits:
                        found_rgb.add((r, g, b))
        elif color_type == 3 and palette is not None:
            for pi in set(rb):
                if pi >= len(palette):
                    raise ValueError(f"PNG palette index {pi} out of range")
                if trns is not None and pi < len(trns) and trns[pi] == 0:
                    continue
                if palette[pi] in BANNED_LEGACY_RGB:
                    found_rgb.add(palette[pi])
        elif color_type == 0:
            for gv in set(rb):
                if trns_gray is not None and gv == trns_gray:
                    continue
                rgb = (gv, gv, gv)
                if rgb in BANNED_LEGACY_RGB:
                    found_rgb.add(rgb)
        elif color_type == 4:
            for gv, a in zip(rb[0::2], rb[1::2]):
                if a > 0:
                    rgb = (gv, gv, gv)
                    if rgb in BANNED_LEGACY_RGB:
                        found_rgb.add(rgb)

    result = tuple(sorted(BANNED_LEGACY_RGB_TO_HEX[rgb] for rgb in found_rgb))
    if len(_PNG_BANNED_HEX_CACHE) >= 256:
        _PNG_BANNED_HEX_CACHE.clear()
    _PNG_BANNED_HEX_CACHE[digest] = result
    return list(result)


def _decode_url_fully(raw: str, max_passes: int = 10) -> str:
    cur = html.unescape(raw)
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _check_badge_urls(label: str, text: str) -> list[str]:
    errors: list[str] = []
    for raw_url in _SHIELDS_URL_RE.findall(text):
        url = _decode_url_fully(raw_url)
        seen_hx: set[str] = set()
        for m in _BADGE_HEX_PAT.finditer(url):
            hx = m.group(1).upper()
            if hx not in seen_hx:
                seen_hx.add(hx)
                errors.append(f"{label}: shields badge uses disallowed hex #{hx} in {raw_url}")
        for fm in _BADGE_FUNC_COLOR_RE.finditer(url):
            cols, _ = _normalize_colors(fm.group(1))
            for col in cols:
                hx = col.lstrip("#").upper()
                if hx in BANNED_BADGE_HEXES and hx not in seen_hx:
                    seen_hx.add(hx)
                    errors.append(f"{label}: shields badge uses disallowed hex #{hx} in {raw_url}")
    return errors


def _split_srcset(srcset: str) -> list[str]:
    urls: list[str] = []
    i = 0
    n = len(srcset)
    while i < n:
        while i < n and srcset[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        start = i
        if srcset[i : i + 5].lower() == "data:":
            comma = srcset.find(",", i)
            if comma == -1:
                urls.append(srcset[start:].strip().split()[0])
                break
            i = comma + 1
            while i < n and srcset[i] not in " \t\r\n,":
                i += 1
            urls.append(srcset[start:i].strip())
        else:
            while i < n and srcset[i] not in " \t\r\n,":
                i += 1
            urls.append(srcset[start:i].strip())
        while i < n and srcset[i] != ",":
            i += 1
        i += 1
    return [u for u in urls if u]


class _ImgTagParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.targets: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() not in ("img", "source"):
            return
        for k, v in attrs:
            kl = k.lower()
            if not v:
                continue
            if kl == "src":
                self.targets.append(v.strip())
            elif kl == "srcset":
                self.targets.extend(_split_srcset(v))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


def _extract_md_image_targets(text: str) -> list[str]:
    ref_defs: dict[str, str] = {}
    for m in _MD_REF_DEF_RE.finditer(text):
        key = m.group(1).strip().casefold()
        val = (m.group(2) or m.group(3) or "").strip()
        if val:
            ref_defs.setdefault(key, val)
    targets: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        start = text.find("![", i)
        if start == -1:
            break
        depth = 1
        j = start + 2
        while j < n and depth > 0:
            ch = text[j]
            if ch == "\\" and j + 1 < n:
                j += 2
                continue
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
            j += 1
        if depth != 0:
            i = start + 2
            continue
        alt_text = text[start + 2 : j - 1]
        if j < n and text[j] == "(":
            k = j + 1
            while k < n and text[k] in " \t\r\n":
                k += 1
            if k < n and text[k] == "<":
                end_ang = text.find(">", k + 1)
                if end_ang != -1:
                    targets.append(text[k + 1 : end_ang].strip())
                    i = end_ang + 1
                    continue
            dest_start = k
            pdepth = 0
            while k < n:
                ch = text[k]
                if ch == "\\" and k + 1 < n:
                    k += 2
                    continue
                if ch == "(":
                    pdepth += 1
                elif ch == ")":
                    if pdepth == 0:
                        break
                    pdepth -= 1
                elif ch in " \t\r\n" and pdepth == 0:
                    break
                k += 1
            dest = text[dest_start:k].strip()
            if dest:
                targets.append(dest)
            i = k + 1
            continue
        if j < n and text[j] == "[":
            end_ref = text.find("]", j + 1)
            if end_ref != -1:
                ref_key = (text[j + 1 : end_ref].strip() or alt_text.strip()).casefold()
                if ref_key in ref_defs:
                    targets.append(ref_defs[ref_key])
                i = end_ref + 1
                continue
        alt_key = alt_text.strip().casefold()
        if alt_key in ref_defs:
            targets.append(ref_defs[alt_key])
        i = j
    return targets


def _extract_image_targets(dtext: str) -> list[str]:
    parser = _ImgTagParser()
    parser.feed(dtext)
    parser.close()
    no_comments = re.sub(r"<!--.*?-->", "", dtext, flags=re.S)
    return parser.targets + _extract_md_image_targets(no_comments)


def _check_doc_relative_images(doc_rel: str, doc_dir: Path, dtext: str, root: Path) -> list[str]:
    errors: list[str] = []
    for target in _extract_image_targets(dtext):
        low = target.lower()
        if low.startswith(("http://", "https://", "//", "data:", "mailto:", "#")):
            continue
        path_only = re.split(r"[?#]", target, maxsplit=1)[0]
        if not path_only:
            continue
        if "\\" in path_only:
            errors.append(f"{doc_rel}: broken relative image link {target}")
            continue
        decoded = _decode_url_fully(path_only) if "%" in path_only else path_only
        if "\x00" in decoded or "\\" in decoded or decoded.startswith("/") or ".." in decoded.split("/"):
            errors.append(f"{doc_rel}: broken relative image link {target}")
            continue
        _, img_err = _read_contained_bytes(doc_dir / decoded, root, f"{doc_rel}: relative image link {target}")
        if img_err is not None:
            errors.append(f"{doc_rel}: broken relative image link {target}")
    return errors


def _has_private_repo_url(dtext: str) -> bool:
    for candidate in (dtext, _decode_url_fully(dtext)):
        norm = re.sub(r"/+", "/", candidate.replace("\\", "/"))
        if _PRIVATE_REPO_URL_RE.search(norm):
            return True
    return False


_URL_STOP_CHARS = frozenset(" \t\r\n\"'<>`)")


def _iter_github_asset_urls(dtext: str) -> list[tuple[int, int, str | None, str, str]]:
    """O(N) non-regex scanner yielding (start, end, scheme, auth_sep, raw_tail) for github.com URLs."""
    out: list[tuple[int, int, str | None, str, str]] = []
    low = dtext.lower()
    pos = 0
    n = len(dtext)
    while pos < n:
        hit = low.find("github.com", pos)
        if hit == -1:
            break
        end = hit + len("github.com")
        if end < n and dtext[end] not in _URL_STOP_CHARS and dtext[end] not in ":/\\%":
            pos = end
            continue
        tok_start = hit
        while tok_start > 0 and dtext[tok_start - 1] not in _URL_STOP_CHARS:
            tok_start -= 1
        tok_end = end
        while tok_end < n and dtext[tok_end] not in _URL_STOP_CHARS:
            tok_end += 1
        tok = dtext[tok_start:tok_end]
        dec_tok = _decode_url_fully(tok)
        m_pre = re.match(r"^(?:(https?):)?([/\\]{2,})(.*)$", dec_tok, re.I)
        if m_pre is not None:
            scheme, norm_sep, norm_rest = m_pre.group(1), m_pre.group(2), m_pre.group(3)
            raw_sep = "//" if tok[len(scheme) + 1 : len(scheme) + 3] == "//" else norm_sep if scheme else (tok[:2] if tok[:2] == "//" else norm_sep)
            # Extract original raw tail starting at authority (preserving backslashes/% for bad-sep detection).
            idx_raw = tok.lower().find("github.com")
            auth_start = idx_raw
            while auth_start > 0 and tok[auth_start - 1] not in "/\\":
                auth_start -= 1
            if scheme is not None and tok_start + len(scheme) + 1 < tok_end:
                after_scheme = tok[len(scheme) + 1 :]
                if after_scheme.lower().startswith(("%2f%2f", "%5c%5c")):
                    raw_sep = after_scheme[:6]
            elif tok.lower().startswith(("%2f%2f", "%5c%5c")):
                raw_sep = tok[:6]
            raw_tail = tok[auth_start:] if auth_start >= 0 else norm_rest
            out.append((tok_start, tok_end, scheme, raw_sep, raw_tail))
        pos = tok_end
    return out


def _check_github_asset_url(doc_rel: str, scheme: str | None, auth_sep: str, raw_tail: str, dtext: str, start: int, assets: Path, assets_base: Path) -> tuple[bool, list[str]]:
    decoded_tail = _decode_url_fully(raw_tail)
    norm_tail = re.sub(r"/+", "/", decoded_tail.replace("\\", "/"))
    m_repo = re.match(r"^(?:(.*)@)?(?:www\.)?github\.com(:\d+)?/AutomatestHQ/\.github/(raw|blob)/([^?#]+)(?:([?#].*))?$", norm_tail, re.I)
    if m_repo is None:
        return False, []
    userinfo, port, mode, after_mode, qfrag = m_repo.groups()
    qfrag = qfrag or ""
    segs_low = [s.lower() for s in after_mode.split("/")]
    if "profile" not in segs_low:
        return False, []
    p_idx = segs_low.index("profile")
    if "assets" not in segs_low[p_idx + 1 :]:
        return False, []
    a_idx = segs_low.index("assets", p_idx + 1)
    ref = "/".join(after_mode.split("/")[:p_idx])
    raw_fname = "/".join(after_mode.split("/")[a_idx + 1 :])
    errs: list[str] = []
    if (
        (scheme or "").lower() != "https"
        or auth_sep != "//"
        or userinfo is not None
        or port is not None
        or _has_active_scheme_before_ws(dtext, start)
    ):
        errs.append(f"{doc_rel}: raw asset URL must use https:// for {raw_fname or raw_tail}")
    had_bad = "\\" in raw_tail or "//" in raw_tail or "%" in raw_tail or a_idx != p_idx + 1
    if not _is_allowed_asset_ref(ref, raw_fname, bad_prefix=had_bad):
        errs.append(f"{doc_rel}: raw asset URL uses non-main ref {ref!r} for {raw_fname or raw_tail}")
    if mode.lower() == "blob":
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(f"https://github.com{qfrag}").query)
        raw_vals = [v.lower() for v in query.get("raw", [])]
        if not any(v in ("true", "1") for v in raw_vals):
            errs.append(f"{doc_rel}: github.com /blob/ image URL missing ?raw=true for {raw_fname or raw_tail}")
    if not raw_fname:
        if had_bad:
            errs.append(f"{doc_rel}: non-canonical asset reference {raw_tail}")
        errs.append(f"{doc_rel}: broken asset reference {raw_tail}")
    else:
        errs.extend(_check_asset_ref_path(doc_rel, raw_fname, assets, assets_base, is_local=False, bad_prefix_sep=had_bad))
    return True, errs


_GH_THEME_FRAG_RE = re.compile(r"(#gh-(?:light|dark)-mode-only)(.*)$", re.I | re.S)
_GH_THEME_TOKEN_RE = re.compile(r"#gh-(?:light|dark)-mode-only", re.I)
_ASSET_THEME_POLARITY_RE = re.compile(r"(?:^|[-_])(light|dark)\.(?:svg|png|gif|jpe?g|webp)$", re.I)
_MD_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_PARA_BREAK_RE = re.compile(r"\r?\n[ \t]*\r?\n")


def _find_matching_backticks_end(text: str, start: int, limit: int) -> int | None:
    j = start
    while j < limit and text[j] == "`":
        j += 1
    tick_len = j - start
    k = j
    while k < limit:
        if text[k] == "`":
            m_end = k
            while m_end < limit and text[m_end] == "`":
                m_end += 1
            if m_end - k == tick_len:
                return m_end
            k = m_end
        else:
            k += 1
    return None


def _strip_inline_code_spans(text: str) -> str:
    """Strip matched CommonMark inline backtick code spans without crossing paragraph breaks."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] != "`":
            out.append(text[i])
            i += 1
            continue
        para_break = _PARA_BREAK_RE.search(text, i)
        limit = para_break.start() if para_break is not None else n
        end_tick = _find_matching_backticks_end(text, i, limit)
        if end_tick is not None:
            i = end_tick
        else:
            j = i
            while j < n and text[j] == "`":
                j += 1
            out.append(text[i:j])
            i = j
    return "".join(out)


def _strip_md_fences_and_comments(dtext: str) -> str:
    """Strip GFM fenced code blocks, HTML comments, and inline code spans in linear order."""
    out_lines: list[str] = []
    in_fence_char = ""
    in_fence_len = 0
    in_comment = False

    for line in dtext.splitlines(keepends=True):
        if in_fence_char:
            stripped = line.rstrip("\r\n")
            if re.match(rf"^ {{0,3}}{re.escape(in_fence_char)}{{{in_fence_len},}}[ \t]*$", stripped):
                in_fence_char = ""
                in_fence_len = 0
            continue

        if not in_comment:
            stripped = line.rstrip("\r\n")
            m_open = _MD_FENCE_OPEN_RE.match(stripped)
            if m_open:
                fence_tok, info = m_open.group(1), m_open.group(2)
                if not (fence_tok[0] == "`" and "`" in info):
                    in_fence_char = fence_tok[0]
                    in_fence_len = len(fence_tok)
                    continue

        cur = line
        kept: list[str] = []
        while cur:
            if in_comment:
                end_idx = cur.find("-->")
                if end_idx == -1:
                    cur = ""
                else:
                    in_comment = False
                    cur = cur[end_idx + 3 :]
            else:
                start_idx = cur.find("<!--")
                tick_idx = cur.find("`")
                if tick_idx != -1 and (start_idx == -1 or tick_idx < start_idx):
                    end_tick = _find_matching_backticks_end(cur, tick_idx, len(cur))
                    if end_tick is not None:
                        kept.append(cur[:tick_idx])
                        cur = cur[end_tick:]
                    else:
                        run_end = tick_idx
                        while run_end < len(cur) and cur[run_end] == "`":
                            run_end += 1
                        kept.append(cur[:run_end])
                        cur = cur[run_end:]
                elif start_idx != -1:
                    kept.append(cur[:start_idx])
                    cur = cur[start_idx + 4 :]
                    in_comment = True
                else:
                    kept.append(cur)
                    cur = ""
        if kept:
            out_lines.append("".join(kept))

    return _strip_inline_code_spans("".join(out_lines))


def _classify_gh_theme_fragment(raw_url: str) -> tuple[str, str | None]:
    if re.search(r"#gh-(?:light|dark)-mode-only\?", raw_url, re.I):
        return "", "trailing_query"
    matches = list(_GH_THEME_TOKEN_RE.finditer(raw_url))
    if not matches:
        return "", None
    if len(matches) > 1:
        return "", "trailing_suffix"
    m = matches[0]
    matched = m.group(0)
    tail = raw_url[m.end() :]
    if tail:
        return "", "trailing_suffix"
    if matched != matched.lower():
        return "", "non_lowercase"
    return matched, None


class _CaliberReadmeHtmlParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.has_picture_or_source: bool = False
        self.theme_anchor_ws_gap: bool = False
        self.nested_theme_anchor: bool = False
        self.unclosed_theme_anchor: bool = False
        self.anchors: list[tuple[str, list[str]]] = []
        self.imgs: list[tuple[dict[str, str], str | None]] = []
        self._anchor_stack: list[int] = []
        self._last_closed_theme_anchor: bool = False
        self._ws_since_theme_anchor: bool = False

    @staticmethod
    def _is_theme_url(url: str) -> bool:
        return bool(_GH_THEME_TOKEN_RE.search(url))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map: dict[str, str] = {}
        for k, v in attrs:
            attr_map.setdefault(k.lower(), v or "")
        if t in ("picture", "source"):
            self.has_picture_or_source = True
            self._last_closed_theme_anchor = False
            self._ws_since_theme_anchor = False
            return
        if t == "a":
            href = attr_map.get("href", "")
            if self._anchor_stack:
                parent_href = self.anchors[self._anchor_stack[-1]][0]
                if self._is_theme_url(parent_href) or self._is_theme_url(href):
                    self.nested_theme_anchor = True
            if self._is_theme_url(href) and self._last_closed_theme_anchor and self._ws_since_theme_anchor:
                self.theme_anchor_ws_gap = True
            self._last_closed_theme_anchor = False
            self._ws_since_theme_anchor = False
            self._anchor_stack.append(len(self.anchors))
            self.anchors.append((href, []))
            return
        if t == "img":
            parent_href: str | None = None
            src = attr_map.get("src", "")
            if self._anchor_stack:
                parent_idx = self._anchor_stack[-1]
                parent_href = self.anchors[parent_idx][0]
                if src.strip():
                    self.anchors[parent_idx][1].append(src)
            else:
                self._last_closed_theme_anchor = False
                self._ws_since_theme_anchor = False
            self.imgs.append((attr_map, parent_href))
            return
        self._last_closed_theme_anchor = False
        self._ws_since_theme_anchor = False

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() == "a":
            self.handle_endtag("a")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a":
            if self._anchor_stack:
                closed_idx = self._anchor_stack.pop()
                closed_href = self.anchors[closed_idx][0]
                self._last_closed_theme_anchor = self._is_theme_url(closed_href)
                self._ws_since_theme_anchor = False
        else:
            self._last_closed_theme_anchor = False
            self._ws_since_theme_anchor = False

    def handle_data(self, data: str) -> None:
        if not self._last_closed_theme_anchor:
            return
        if _PARA_BREAK_RE.search(data):
            self._last_closed_theme_anchor = False
            self._ws_since_theme_anchor = False
            return
        if data.strip() == "":
            if data:
                self._ws_since_theme_anchor = True
        else:
            self._last_closed_theme_anchor = False
            self._ws_since_theme_anchor = False

    def close(self) -> None:
        super().close()
        if any(self._is_theme_url(self.anchors[idx][0]) for idx in self._anchor_stack):
            self.unclosed_theme_anchor = True


def _parse_pos_int_attr(raw: str | None) -> int | None:
    if raw is None or not re.fullmatch(r"[1-9]\d*", raw):
        return None
    return int(raw)


def _resolve_asset_dim_key(src: str) -> str | None:
    path_only = re.split(r"[?#]", src, maxsplit=1)[0]
    decoded = _decode_percent_path(path_only).replace("\\", "/")
    m = re.search(r"(?:^|/)profile/assets/(.+)$", decoded, re.I)
    if not m:
        return None
    norm = posixpath.normpath(m.group(1))
    if norm in ("", ".") or norm.startswith("../") or norm == ".." or norm.startswith("/"):
        return None
    return norm


def _is_lockup_src(src: str) -> bool:
    path_only = re.split(r"[?#]", src, maxsplit=1)[0]
    decoded = _decode_percent_path(path_only).replace("\\", "/").lower()
    fname = decoded.rsplit("/", 1)[-1]
    return "-lockup-" in fname or fname in ("lockup-light.svg", "lockup-dark.svg")


def _check_readme_dual_theme_caliber_v2(
    doc_rel: str,
    dtext_visible: str,
    img_targets: set[str],
    asset_dims: dict[str, tuple[float, float]] | None = None,
) -> list[str]:
    errors: list[str] = []
    html_parser = _CaliberReadmeHtmlParser()
    html_parser.feed(dtext_visible)
    html_parser.close()

    if html_parser.has_picture_or_source or re.search(r"<\s*(?:picture|source)\b", dtext_visible, re.I):
        errors.append(f"{doc_rel}: forbidden <picture>/<source> tag (use paired #gh-light-mode-only/#gh-dark-mode-only anchors)")
    if html_parser.theme_anchor_ws_gap:
        errors.append(f"{doc_rel}: whitespace forbidden between paired #gh-light-mode-only/#gh-dark-mode-only anchors")
    if html_parser.nested_theme_anchor:
        errors.append(f"{doc_rel}: nested or unclosed #gh-*-mode-only <a> tag is forbidden")
    if html_parser.unclosed_theme_anchor:
        errors.append(f"{doc_rel}: unclosed #gh-*-mode-only <a> tag")

    light_a = 0
    dark_a = 0
    saw_trailing_query = False
    for href, child_imgs in html_parser.anchors:
        h_frag, h_err = _classify_gh_theme_fragment(href)
        if h_frag == "#gh-light-mode-only":
            light_a += 1
        elif h_frag == "#gh-dark-mode-only":
            dark_a += 1
        elif h_err == "trailing_query":
            saw_trailing_query = True
        elif h_err == "non_lowercase":
            errors.append(
                f"{doc_rel}: non-lowercase #gh-*-mode-only fragment in anchor {href!r} breaks case-sensitive GitHub CSS selector"
            )
        elif h_err == "trailing_suffix":
            errors.append(
                f"{doc_rel}: trailing suffix after #gh-*-mode-only fragment in anchor {href!r} breaks GitHub CSS selector"
            )
        if h_frag and not child_imgs:
            errors.append(f"{doc_rel}: {h_frag} anchor missing nested <img> for {href!r}")

    light_img = 0
    dark_img = 0
    for img, parent_href in html_parser.imgs:
        src = img.get("src", "")
        s_frag, s_err = _classify_gh_theme_fragment(src)
        if s_frag == "#gh-light-mode-only":
            light_img += 1
        elif s_frag == "#gh-dark-mode-only":
            dark_img += 1
        elif s_err == "trailing_query":
            saw_trailing_query = True
        elif s_err == "non_lowercase":
            errors.append(
                f"{doc_rel}: non-lowercase #gh-*-mode-only fragment in img {src!r} breaks case-sensitive GitHub CSS selector"
            )
        elif s_err == "trailing_suffix":
            errors.append(
                f"{doc_rel}: trailing suffix after #gh-*-mode-only fragment in img {src!r} breaks GitHub CSS selector"
            )

        if parent_href is not None:
            p_frag, _ = _classify_gh_theme_fragment(parent_href)
            if p_frag != s_frag:
                errors.append(
                    f"{doc_rel}: mismatched #gh-*-mode-only fragments between anchor ({parent_href!r}) and img ({src!r})"
                )
        elif s_frag:
            errors.append(f"{doc_rel}: {s_frag} image must be wrapped in a matching anchor for {src!r}")

        if s_frag and src:
            path_only = re.split(r"[?#]", src, maxsplit=1)[0]
            fname = _decode_percent_path(path_only).replace("\\", "/").rsplit("/", 1)[-1].lower()
            m_theme = _ASSET_THEME_POLARITY_RE.search(fname)
            if m_theme is not None:
                asset_theme = m_theme.group(1).lower()
                frag_theme = "light" if s_frag == "#gh-light-mode-only" else "dark"
                if asset_theme != frag_theme:
                    errors.append(f"{doc_rel}: inverted theme asset {src!r} paired with {s_frag}")

    if light_a == 0 or dark_a == 0:
        errors.append(f"{doc_rel}: missing paired #gh-light-mode-only/#gh-dark-mode-only anchors")
    elif light_a != dark_a:
        errors.append(f"{doc_rel}: unbalanced #gh-light-mode-only ({light_a}) vs #gh-dark-mode-only ({dark_a}) anchors")
    if light_img == 0 or dark_img == 0:
        errors.append(f"{doc_rel}: missing paired #gh-light-mode-only/#gh-dark-mode-only image fragments")
    elif light_img != dark_img:
        errors.append(f"{doc_rel}: unbalanced #gh-light-mode-only ({light_img}) vs #gh-dark-mode-only ({dark_img}) image fragments")
    if saw_trailing_query or re.search(r"#gh-(?:light|dark)-mode-only\?", dtext_visible, re.I):
        errors.append(f"{doc_rel}: trailing query string after #gh-*-mode-only fragment breaks GitHub CSS selector")

    if doc_rel == "profile/README.md":
        for md_img in _extract_md_image_targets(dtext_visible):
            errors.append(
                f"{doc_rel}: Zero-CLS forbids Markdown image embed {md_img!r} (use HTML <img> with explicit width/height)"
            )
    else:
        for md_img in _extract_md_image_targets(dtext_visible):
            if _GH_THEME_FRAG_RE.search(md_img):
                errors.append(
                    f"{doc_rel}: Markdown image embed {md_img!r} cannot use #gh-*-mode-only (use paired HTML <a><img></a> with explicit width/height)"
                )

    asset_dims_ci: dict[str, tuple[float, float]] = (
        {k.casefold(): v for k, v in asset_dims.items()} if asset_dims is not None else {}
    )
    for img, _ in html_parser.imgs:
        src = img.get("src", "").strip()
        if not src:
            continue
        is_shields = bool(_SHIELDS_URL_RE.match(src))
        is_lockup = _is_lockup_src(src)
        w_val = _parse_pos_int_attr(img.get("width", "").strip() or None)
        h_val = _parse_pos_int_attr(img.get("height", "").strip() or None)

        if doc_rel == "profile/README.md":
            if is_shields:
                if not src.lower().startswith("https://"):
                    errors.append(f"{doc_rel}: shields badge must use https:// for {src!r}")
                if re.search(r"[?&]style=for-the-badge(?:[&#]|$)", _decode_url_fully(src), re.I):
                    errors.append(f"{doc_rel}: shields badge must use flat-square (20px), not for-the-badge: {src!r}")
                if h_val != 20:
                    errors.append(f"{doc_rel}: Zero-CLS shields badge must declare height='20' for {src!r}")
                continue
            if w_val is None or h_val is None:
                errors.append(f"{doc_rel}: Zero-CLS <img> missing explicit positive integer width/height for {src!r}")
                continue
        elif is_lockup:
            if w_val is None or h_val is None:
                errors.append(f"{doc_rel}: Zero-CLS lockup <img> missing explicit positive integer width/height for {src!r}")
                continue
        else:
            continue

        if is_lockup and str(h_val) not in ("72", "40"):
            errors.append(f"{doc_rel}: lockup height must be 72 or 40 for {src!r}")
        if asset_dims is not None and w_val is not None and h_val is not None:
            dim_key = _resolve_asset_dim_key(src)
            if dim_key:
                act_dims = asset_dims.get(dim_key) or asset_dims_ci.get(dim_key.casefold())
                if act_dims is not None:
                    act_w, act_h = act_dims
                    if act_h > 0:
                        ratio_diff = abs((w_val / h_val) - (act_w / act_h))
                        if ratio_diff > 0.05:
                            errors.append(
                                f"{doc_rel}: Zero-CLS aspect-ratio drift for {src!r} "
                                f"(declared {w_val}x{h_val} vs intrinsic {act_w:g}x{act_h:g})"
                            )

    if doc_rel != "profile/README.md":
        return errors
    for hero_gif in ("hero-light.gif", "hero-dark.gif"):
        frag = "#gh-dark-mode-only" if "dark" in hero_gif else "#gh-light-mode-only"
        pinned_re = re.compile(
            rf"^https://raw\.githubusercontent\.com/AutomatestHQ/\.github/[0-9a-f]{{40}}/profile/assets/{re.escape(_CENTRAL_HERO_DIR)}{re.escape(hero_gif)}{re.escape(frag)}$"
        )
        if not any(pinned_re.fullmatch(t) for t in img_targets):
            errors.append(f"{doc_rel}: missing hero GIF reference {hero_gif!r}")
    for target in sorted(img_targets):
        if re.search(r"\.(?:png|jpe?g|webp)(?:[?#]|$)", target, re.I):
            errors.append(f"{doc_rel}: forbidden static image embed {target!r}")
    return errors


_check_profile_readme_caliber_v2 = _check_readme_dual_theme_caliber_v2


def _validate_gif_bytes(data: bytes) -> tuple[int, int]:
    if len(data) < 10 or data[:6] not in (b"GIF87a", b"GIF89a"):
        raise ValueError("invalid GIF signature/length")
    w, h = struct.unpack("<HH", data[6:10])
    if w == 0 or h == 0:
        raise ValueError(f"invalid GIF dimensions {w}x{h}")
    return (w, h)


def _iter_asset_files(assets: Path, assets_base: Path) -> tuple[list[tuple[str, Path]], list[str]]:
    """Collect all hosted asset files under profile/assets/ (excluding asset-manifest.json)."""
    found: list[tuple[str, Path]] = []
    errors: list[str] = []

    def walk_dir(cur: Path) -> None:
        for entry in sorted(cur.iterdir(), key=lambda p: p.name):
            rel = entry.relative_to(assets).as_posix()
            if entry.is_symlink():
                errors.append(f"profile/assets/{rel}: symlink is not allowed")
                continue
            try:
                resolved = entry.resolve()
            except OSError as exc:
                errors.append(f"profile/assets/{rel}: unresolvable path ({exc})")
                continue
            if not resolved.is_relative_to(assets_base):
                errors.append(f"profile/assets/{rel}: escapes profile/assets root")
                continue
            if entry.is_dir():
                walk_dir(entry)
            elif entry.is_file():
                if rel == ASSET_MANIFEST_FILE:
                    continue
                found.append((rel, entry))

    walk_dir(assets)
    found.sort(key=lambda item: item[0])
    return found, errors


def _num_for_manifest(val: float) -> int | float:
    return int(val) if float(val).is_integer() else round(float(val), 4)


def _strict_json_loads(raw_text: str) -> object:
    def reject_constant(token: str) -> None:
        raise ValueError(f"forbidden non-standard JSON constant {token!r}")

    def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key {k!r}")
            obj[k] = v
        return obj

    return json.loads(raw_text, parse_constant=reject_constant, object_pairs_hook=reject_duplicate_keys)


def build_asset_manifest(root: Path) -> dict[str, object]:
    """Build deterministic Caliber v2.1 asset-manifest.json payload from profile/assets/."""
    root_res = root.resolve()
    profile_dir = root_res / "profile"
    if profile_dir.is_symlink() or not profile_dir.is_dir() or not profile_dir.resolve().is_relative_to(root_res):
        raise ValueError("profile: missing, symlink, or escapes repo root")
    assets = profile_dir / "assets"
    if assets.is_symlink() or not assets.is_dir() or not assets.resolve().is_relative_to(root_res):
        raise ValueError("profile/assets: missing, symlink, or escapes repo root")
    manifest_target = assets / ASSET_MANIFEST_FILE
    if manifest_target.is_symlink():
        raise ValueError(f"profile/assets/{ASSET_MANIFEST_FILE}: symlink is not allowed")

    assets_base = assets.resolve()
    files, errs = _iter_asset_files(assets, assets_base)
    if errs:
        raise ValueError("; ".join(errs))
    entries: list[dict[str, object]] = []
    for rel, path in files:
        raw = path.read_bytes()
        ext = path.suffix.lstrip(".").lower()
        if ext not in ALLOWED_ASSET_TYPES:
            raise ValueError(f"profile/assets/{rel}: disallowed asset file type {ext!r}")
        entry: dict[str, object] = {
            "path": rel,
            "type": ext,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        if ext == "png":
            (w, h), _ = _validate_png_bytes(raw)
            entry["width"] = w
            entry["height"] = h
        elif ext == "gif":
            w, h = _validate_gif_bytes(raw)
            entry["width"] = w
            entry["height"] = h
        elif ext == "svg":
            xml_root = ET.fromstring(raw.decode("utf-8"))
            w = _parse_num(xml_root.attrib.get("width", "0"))
            h = _parse_num(xml_root.attrib.get("height", "0"))
            entry["width"] = _num_for_manifest(w)
            entry["height"] = _num_for_manifest(h)
        entry["caliberV21Compliant"] = True
        entries.append(entry)
    return {
        "schema": EXPECTED_ASSET_MANIFEST_SCHEMA,
        "version": EXPECTED_ASSET_MANIFEST_VERSION,
        "caliberSpec": EXPECTED_ASSET_MANIFEST_CALIBER_SPEC,
        "bannedLegacyHexCount": len(BANNED_LEGACY_HEXES),
        "assetCount": len(entries),
        "assets": entries,
    }


def _check_asset_manifest(
    root: Path,
    assets: Path,
    asset_dims: dict[str, tuple[float, float]],
    disk_files: list[tuple[str, Path]] | None = None,
) -> list[str]:
    errors: list[str] = []
    assets_base = assets.resolve()
    manifest_rel = f"profile/assets/{ASSET_MANIFEST_FILE}"
    manifest_raw, m_err = _read_contained_bytes(assets / ASSET_MANIFEST_FILE, root, manifest_rel)
    if m_err is not None or manifest_raw is None:
        return [m_err or f"{manifest_rel}: missing required deterministic asset manifest"]
    try:
        manifest_text = manifest_raw.decode("utf-8")
        manifest = _strict_json_loads(manifest_text)
    except (UnicodeDecodeError, ValueError) as exc:
        return [f"{manifest_rel}: unreadable UTF-8 JSON ({exc})"]
    if not isinstance(manifest, dict):
        return [f"{manifest_rel}: root must be a JSON object"]

    extra_root_keys = sorted(set(manifest.keys()) - _ASSET_MANIFEST_ROOT_KEYS)
    if extra_root_keys:
        errors.append(f"{manifest_rel}: unsupported top-level keys {extra_root_keys}")

    if manifest.get("schema") != EXPECTED_ASSET_MANIFEST_SCHEMA:
        errors.append(f"{manifest_rel}: schema {manifest.get('schema')!r} != {EXPECTED_ASSET_MANIFEST_SCHEMA!r}")
    if manifest.get("version") != EXPECTED_ASSET_MANIFEST_VERSION:
        errors.append(f"{manifest_rel}: version {manifest.get('version')!r} != {EXPECTED_ASSET_MANIFEST_VERSION!r}")
    if manifest.get("caliberSpec") != EXPECTED_ASSET_MANIFEST_CALIBER_SPEC:
        errors.append(
            f"{manifest_rel}: caliberSpec {manifest.get('caliberSpec')!r} != {EXPECTED_ASSET_MANIFEST_CALIBER_SPEC!r}"
        )
    banned_cnt = manifest.get("bannedLegacyHexCount")
    if isinstance(banned_cnt, bool) or not isinstance(banned_cnt, int) or banned_cnt != len(BANNED_LEGACY_HEXES):
        errors.append(
            f"{manifest_rel}: bannedLegacyHexCount {banned_cnt!r} != {len(BANNED_LEGACY_HEXES)}"
        )

    entries = manifest.get("assets")
    if not isinstance(entries, list) or not entries:
        return errors + [f"{manifest_rel}: assets must be a non-empty JSON array"]

    declared_count = manifest.get("assetCount")
    if isinstance(declared_count, bool) or not isinstance(declared_count, int) or declared_count != len(entries):
        errors.append(f"{manifest_rel}: assetCount {declared_count!r} != len(assets) ({len(entries)})")

    if disk_files is None:
        disk_files, walk_errs = _iter_asset_files(assets, assets_base)
        errors.extend(walk_errs)
    disk_map = dict(disk_files)

    seen_paths: list[str] = []
    seen_set: set[str] = set()
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"{manifest_rel}: assets[{idx}] must be a JSON object")
            continue
        rel = entry.get("path")
        if not isinstance(rel, str) or not rel or "\\" in rel or rel.startswith("/") or ".." in rel.split("/") or rel == ASSET_MANIFEST_FILE:
            errors.append(f"{manifest_rel}: assets[{idx}] invalid path {rel!r}")
            continue
        if rel in seen_set:
            errors.append(f"{manifest_rel}: duplicate asset entry {rel!r}")
            continue
        seen_set.add(rel)
        seen_paths.append(rel)

        if entry.get("caliberV21Compliant") is not True:
            errors.append(f"{manifest_rel}: {rel} must set caliberV21Compliant=true")

        asset_path = disk_map.get(rel)
        if asset_path is None:
            errors.append(f"{manifest_rel}: pinned asset missing on disk: {rel}")
            continue

        raw, f_err = _read_contained_bytes(asset_path, assets_base, f"profile/assets/{rel}")
        if f_err is not None or raw is None:
            errors.append(f_err or f"profile/assets/{rel}: unreadable")
            continue

        exp_ext = asset_path.suffix.lstrip(".").lower()
        allowed_entry_keys = _ASSET_MANIFEST_IMG_ENTRY_KEYS if exp_ext in ("png", "gif", "svg") else _ASSET_MANIFEST_BASE_ENTRY_KEYS
        extra_entry_keys = sorted(set(entry.keys()) - allowed_entry_keys)
        if extra_entry_keys:
            errors.append(f"{manifest_rel}: {rel} has unsupported keys {extra_entry_keys}")

        got_type = entry.get("type")
        if not isinstance(got_type, str) or got_type not in ALLOWED_ASSET_TYPES or got_type != exp_ext:
            errors.append(f"{manifest_rel}: {rel} type {got_type!r} != expected {exp_ext!r}")

        mbytes = entry.get("bytes")
        if isinstance(mbytes, bool) or not isinstance(mbytes, int) or mbytes != len(raw):
            errors.append(f"{manifest_rel}: {rel} byte count {mbytes!r} != actual {len(raw)}")

        msha = entry.get("sha256")
        got_sha = hashlib.sha256(raw).hexdigest()
        if not isinstance(msha, str) or not re.fullmatch(r"[0-9a-f]{64}", msha) or msha != got_sha:
            errors.append(
                f"{manifest_rel}: {rel} SHA-256 mismatch (manifest={str(msha)[:12]} != actual={got_sha[:12]})"
            )

        if exp_ext in ("png", "gif", "svg"):
            actual_dims = asset_dims.get(rel)
            mw, mh = entry.get("width"), entry.get("height")
            valid_types = (int,) if exp_ext in ("png", "gif") else (int, float)
            if (
                isinstance(mw, bool)
                or isinstance(mh, bool)
                or not isinstance(mw, valid_types)
                or not isinstance(mh, valid_types)
                or not math.isfinite(float(mw))
                or not math.isfinite(float(mh))
                or mw <= 0
                or mh <= 0
            ):
                errors.append(f"{manifest_rel}: {rel} missing valid positive width/height ({mw!r}x{mh!r})")
            elif actual_dims is None:
                errors.append(f"{manifest_rel}: {rel} missing verified intrinsic dimensions")
            elif abs(float(mw) - actual_dims[0]) > 0.01 or abs(float(mh) - actual_dims[1]) > 0.01:
                errors.append(
                    f"{manifest_rel}: {rel} dimensions {mw}x{mh} != actual {actual_dims[0]:g}x{actual_dims[1]:g}"
                )

    if seen_paths != sorted(seen_paths):
        errors.append(f"{manifest_rel}: assets array must be sorted deterministically by path")

    unpinned = sorted(rel for rel in disk_map if rel not in seen_set)
    for rel in unpinned:
        errors.append(f"{manifest_rel}: unpinned hosted asset under profile/assets/: {rel}")

    if not errors and manifest_text != json.dumps(manifest, indent=2) + "\n":
        errors.append(f"{manifest_rel}: JSON formatting must match canonical 2-space indent + trailing newline")

    return errors


def check_repo(root: Path, *, check_manifest: bool = True) -> list[str]:
    root = root.resolve()
    errors: list[str] = []
    profile_dir = root / "profile"
    if profile_dir.is_symlink() or not profile_dir.is_dir() or not profile_dir.resolve().is_relative_to(root):
        return ["profile: missing, symlink, or escapes repo root"]
    assets = profile_dir / "assets"
    if assets.is_symlink() or not assets.is_dir() or not assets.resolve().is_relative_to(root):
        return ["profile/assets: missing, symlink, or escapes repo root"]
    assets_base = assets.resolve()
    disk_files, walk_errs = _iter_asset_files(assets, assets_base)
    errors.extend(walk_errs)

    wide_lockups: dict[str, str] = {
        f"{slug}-lockup-{theme}.svg": name
        for slug, name in CALIBER_CANONICAL_NAMES.items()
        for theme in ("light", "dark")
    }
    asset_files = [p for p in assets.iterdir() if p.is_file() or p.is_symlink()]
    found_light = sorted(p.name for p in asset_files if p.name.lower().endswith("-lockup-light.svg"))
    found_dark = sorted(p.name for p in asset_files if p.name.lower().endswith("-lockup-dark.svg"))
    exp_light = sorted(f"{slug}-lockup-light.svg" for slug in CALIBER_CANONICAL_NAMES)
    exp_dark = sorted(f"{slug}-lockup-dark.svg" for slug in CALIBER_CANONICAL_NAMES)
    if found_light != exp_light:
        errors.append(f"profile/assets: *-lockup-light.svg set {found_light} != {exp_light}")
    if found_dark != exp_dark:
        errors.append(f"profile/assets: *-lockup-dark.svg set {found_dark} != {exp_dark}")
    for req_svg in CALIBER_EXTRA_SVGS:
        req_path = assets / req_svg
        if req_path.is_symlink() or not req_path.is_file() or not req_path.resolve().is_relative_to(root):
            errors.append(f"profile/assets/{req_svg}: required Caliber Duo SVG missing, symlink, or escapes repo root")

    for rel, fpath in disk_files:
        ext = fpath.suffix.lstrip(".").lower()
        if ext not in ALLOWED_ASSET_TYPES:
            errors.append(f"profile/assets/{rel}: disallowed hosted asset file type {ext!r}")

    svgs = [(rel, p) for rel, p in disk_files if p.suffix.lower() == ".svg"]
    asset_dims: dict[str, tuple[float, float]] = {}
    if not svgs:
        errors.append("profile/assets: no SVG files found")
    for rel, svg in svgs:
        label = f"profile/assets/{rel}"
        raw_bytes, s_err = _read_contained_bytes(svg, root, label)
        if s_err is not None or raw_bytes is None:
            errors.append(s_err or f"{label}: unreadable")
            continue
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{label}: invalid UTF-8 ({exc})")
            continue
        try:
            xml_root = ET.fromstring(text)
        except ET.ParseError as exc:
            errors.append(f"{label}: invalid XML ({exc})")
            continue
        if xml_root.attrib.get("data-geometry") != "caliber-v1":
            errors.append(f'{label}: missing data-geometry="caliber-v1"')
        try:
            canvas_w = _parse_num(xml_root.attrib.get("width", "0"))
            canvas_h = _parse_num(xml_root.attrib.get("height", "0"))
        except ValueError:
            errors.append(f"{label}: invalid width/height attributes")
            continue
        if canvas_w <= 0 or canvas_h <= 0:
            errors.append(f"{label}: non-positive width/height {canvas_w}x{canvas_h}")
            continue
        asset_dims[rel] = (canvas_w, canvas_h)
        canonical_product = ""
        svg_name_cf = svg.name.casefold()
        if svg.name in CHAOS_VR_SYMBOL_SVGS or svg.name in CHAOS_VR_LOCKUP_SVGS:
            canonical_product = "chaos-vr"
        else:
            for prefix in ("chaos-hub", "shaft", "chaos", "automatest", "omg"):
                if svg_name_cf.startswith(f"{prefix}-"):
                    canonical_product = prefix
                    break
        attr_product = xml_root.attrib.get("data-product", "").casefold()
        if canonical_product and attr_product and not (attr_product == canonical_product or attr_product.startswith(f"{canonical_product}-")):
            errors.append(f"{label}: data-product {attr_product!r} mismatches filename brand {canonical_product!r}")
        product = canonical_product or attr_product
        is_dark = "dark" in svg_name_cf
        errors.extend(_audit_svg_tree(label, xml_root, product, is_dark, canvas_w, canvas_h))
        errors.extend(_check_svg_space_separated_names(label, xml_root))

        if rel in wide_lockups:
            errors.extend(_check_caliber_svg_safety(label, text, xml_root))
            errors.extend(
                _check_wide_lockup_geometry(
                    label, xml_root, canvas_w, canvas_h, wide_lockups[rel], report_stroke_errors=False
                )
            )
            if rel in CHAOS_VR_LOCKUP_SVGS:
                errors.extend(_check_chaos_vr_emblem(label, svg.name, xml_root, canvas_w, canvas_h))
        elif rel in CALIBER_EXTRA_SVGS:
            exp_w, exp_h, exp_aria = CALIBER_EXTRA_SVGS[rel]
            errors.extend(_check_caliber_svg_safety(label, text, xml_root))
            if (canvas_w, canvas_h) != (exp_w, exp_h):
                errors.append(f"{label}: dimensions {canvas_w:g}x{canvas_h:g} != {exp_w:g}x{exp_h:g}")
            if xml_root.attrib.get("aria-label") != exp_aria:
                errors.append(f"{label}: aria-label {xml_root.attrib.get('aria-label')!r} != {exp_aria!r}")
            if rel in CHAOS_VR_SYMBOL_SVGS:
                errors.extend(_check_chaos_vr_emblem(label, svg.name, xml_root, canvas_w, canvas_h))
        elif rel in ("lockup-light.svg", "lockup-dark.svg") or "lockup-" in svg_name_cf:
            if (canvas_w, canvas_h) != (LOCKUP_W, LOCKUP_H):
                errors.append(f"{label}: lockup dimensions {canvas_w:g}x{canvas_h:g} != {int(LOCKUP_W)}x{int(LOCKUP_H)}")
            errors.extend(_check_lockup_geometry(label, xml_root, canvas_w, canvas_h, report_stroke_errors=False))
        elif "/" in rel:
            errors.extend(_check_caliber_svg_safety(label, text, xml_root))

    errors.extend(_check_caliber_fonts(root, assets))

    pngs = {rel: p for rel, p in disk_files if p.suffix.lower() == ".png"}
    for name in EXPECTED_PNG_DIMS:
        if name not in pngs:
            errors.append(f"profile/assets/{name}: required PNG missing")
    for rel, png_path in sorted(pngs.items()):
        p_raw, p_err = _read_contained_bytes(png_path, root, f"profile/assets/{rel}")
        if p_err is not None or p_raw is None:
            errors.append(p_err or f"profile/assets/{rel}: unreadable")
            continue
        try:
            got_dims, got_sha = _validate_png_bytes(p_raw)
        except ValueError as exc:
            errors.append(f"profile/assets/{rel}: {exc}")
            continue
        asset_dims[rel] = (float(got_dims[0]), float(got_dims[1]))
        exp_dims = EXPECTED_PNG_DIMS.get(rel)
        if exp_dims is not None and got_dims != exp_dims:
            errors.append(f"profile/assets/{rel}: dimensions {got_dims[0]}x{got_dims[1]} != {exp_dims[0]}x{exp_dims[1]}")
        pinned_sha = PINNED_PNG_SHA256.get(rel)
        if pinned_sha and got_sha != pinned_sha:
            errors.append(f"profile/assets/{rel}: pinned SHA-256 changed ({got_sha[:12]} != {pinned_sha[:12]})")
        try:
            banned_png_hexes = _check_png_banned_hexes(p_raw)
        except ValueError as exc:
            errors.append(f"profile/assets/{rel}: PNG pixel audit failed ({exc})")
        else:
            for bhx in banned_png_hexes:
                errors.append(f"profile/assets/{rel}: PNG contains banned legacy hex {bhx}")

    hero_l_raw, hl_err = _read_contained_bytes(assets / "hero-light.png", root, "profile/assets/hero-light.png")
    hero_b_raw, hb_err = _read_contained_bytes(assets / "automatest-github-hero-banner.png", root, "profile/assets/automatest-github-hero-banner.png")
    if hl_err is not None or hb_err is not None or hero_l_raw is None or hero_b_raw is None:
        errors.append("profile/assets: missing, symlink, or unreadable paired hero-light.png / automatest-github-hero-banner.png")
    elif hero_l_raw != hero_b_raw:
        errors.append("profile/assets: hero-light.png and automatest-github-hero-banner.png must stay byte-identical")

    gifs = {rel: p for rel, p in disk_files if p.suffix.lower() == ".gif"}
    for hero_gif in ("hero-light.gif", "hero-dark.gif"):
        if hero_gif not in gifs:
            errors.append(f"profile/assets/{hero_gif}: required GIF missing")
    for rel_g, gpath in sorted(gifs.items()):
        g_raw, g_err = _read_contained_bytes(gpath, assets_base, f"profile/assets/{rel_g}")
        if g_err is not None or g_raw is None:
            errors.append(g_err or f"profile/assets/{rel_g}: unreadable GIF")
            continue
        try:
            g_dims = _validate_gif_bytes(g_raw)
        except ValueError as exc:
            errors.append(f"profile/assets/{rel_g}: {exc}")
            continue
        asset_dims[rel_g] = (float(g_dims[0]), float(g_dims[1]))
        if (rel_g in ("hero-light.gif", "hero-dark.gif") or rel_g.lower().startswith("heroes/")) and g_dims != (960, 540):
            errors.append(f"profile/assets/{rel_g}: dimensions {g_dims[0]}x{g_dims[1]} != 960x540")

    if check_manifest:
        errors.extend(_check_asset_manifest(root, assets, asset_dims, disk_files=disk_files))
    for doc_rel in ("README.md", "profile/README.md"):
        doc = root / doc_rel
        doc_raw, d_err = _read_contained_bytes(doc, root, doc_rel)
        if d_err is not None or doc_raw is None:
            errors.append(d_err or f"{doc_rel}: missing")
            continue
        try:
            dtext = doc_raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{doc_rel}: invalid UTF-8 ({exc})")
            continue
        if "automa-test" in dtext.casefold():
            errors.append(f"{doc_rel}: forbidden legacy AUTOMA-TEST string")
        seen_joined: set[str] = set()
        for m_joined in _JOINED_CHAOS_PRODUCT_RE.finditer(dtext):
            bad_name = m_joined.group(0)
            if bad_name not in seen_joined:
                seen_joined.add(bad_name)
                errors.append(f"{doc_rel}: non-canonical joined Chaos product name {bad_name!r} (use Space-Separated Title Case)")
        if doc_rel in ("profile/README.md", "README.md"):
            dtext_visible = _strip_md_fences_and_comments(dtext)
            img_targets = set(_extract_image_targets(dtext_visible))
            if doc_rel == "profile/README.md":
                for prod_name in CHAOS_CANONICAL_PRODUCT_NAMES:
                    if not re.search(rf"\b{re.escape(prod_name)}\b", dtext_visible):
                        errors.append(f"{doc_rel}: missing canonical Chaos product name {prod_name!r}")
                for vr_lockup in sorted(CHAOS_VR_LOCKUP_SVGS):
                    frag = "#gh-dark-mode-only" if "dark" in vr_lockup else "#gh-light-mode-only"
                    expected_url = f"https://raw.githubusercontent.com/AutomatestHQ/.github/main/profile/assets/{vr_lockup}{frag}"
                    if expected_url not in img_targets:
                        errors.append(f"{doc_rel}: missing Chaos VR lockup reference {vr_lockup!r}")
            errors.extend(_check_readme_dual_theme_caliber_v2(doc_rel, dtext_visible, img_targets, asset_dims=asset_dims))
        errors.extend(_scan_text_legacy_hexes(doc_rel, dtext))
        if _hex_pat("#526378").search(dtext):
            errors.append(f"{doc_rel}: parent Automatest doc must not contain #526378")
        errors.extend(_check_badge_urls(doc_rel, dtext))
        if _has_private_repo_url(dtext):
            errors.append(f"{doc_rel}: forbidden private repository URL AutomatestHQ/chaos-hub")
        errors.extend(_check_doc_relative_images(doc_rel, doc.parent, dtext, root))
        masked = list(dtext)
        for s, e, scheme, auth_sep, raw_tail in _iter_github_asset_urls(dtext):
            matched_gh, gh_errs = _check_github_asset_url(doc_rel, scheme, auth_sep, raw_tail, dtext, s, assets, assets_base)
            if matched_gh:
                masked[s:e] = [" "] * (e - s)
                errors.extend(gh_errs)
        for m in _ASSET_URL_RE.finditer(dtext):
            scheme, auth_sep, raw_tail = m.groups()
            parsed = _parse_raw_asset_url(raw_tail)
            if parsed is None:
                continue
            ref, fname, bad_prefix = parsed
            s, e = m.span()
            masked[s:e] = [" "] * (e - s)
            target_label = fname or raw_tail
            if (scheme or "").lower() != "https" or auth_sep != "//" or _has_active_scheme_before_ws(dtext, s):
                errors.append(f"{doc_rel}: raw asset URL must use https:// for {target_label}")
            if not _is_allowed_asset_ref(ref, fname, bad_prefix=bad_prefix):
                errors.append(f"{doc_rel}: raw asset URL uses non-main ref {ref!r} for {target_label}")
            if not fname:
                if bad_prefix:
                    errors.append(f"{doc_rel}: non-canonical asset reference {raw_tail}")
                errors.append(f"{doc_rel}: broken asset reference {raw_tail}")
            else:
                errors.extend(_check_asset_ref_path(doc_rel, fname, assets, assets_base, is_local=False, bad_prefix_sep=bad_prefix))
        for m in _MD_URL_RE.finditer(dtext):
            s, e = m.span()
            masked[s:e] = [" "] * (e - s)
        for m in _LOCAL_ASSET_RE.finditer("".join(masked)):
            dot_sep, raw_tok = m.groups()
            parsed_local = _parse_local_asset_ref(dot_sep, raw_tok)
            if parsed_local is None:
                continue
            fname, bad_prefix, display = parsed_local
            if not fname:
                if bad_prefix:
                    errors.append(f"{doc_rel}: non-canonical local asset reference {display}")
                continue
            errors.extend(_check_asset_ref_path(doc_rel, fname, assets, assets_base, is_local=True, bad_prefix_sep=bad_prefix))

    return errors


def _decode_percent_path(raw: str) -> str:
    cur = raw
    for _ in range(5):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _resolve_url_segments(raw_path: str) -> tuple[list[str], bool]:
    has_pct = "%" in raw_path
    has_bs = "\\" in raw_path
    decoded = _decode_percent_path(raw_path.replace("\\", "/")).replace("\\", "/")
    had_bad = has_pct or has_bs or "//" in raw_path or "%" in decoded or "\x00" in decoded
    stack: list[str] = []
    for part in decoded.split("/"):
        if part == "":
            continue
        if part == ".":
            had_bad = True
            continue
        if part == "..":
            had_bad = True
            if stack:
                stack.pop()
            continue
        stack.append(part)
    return stack, had_bad


def _parse_raw_asset_url(raw_tail: str) -> tuple[str, str, bool] | None:
    path_only = re.split(r"[?#]", raw_tail, maxsplit=1)[0]
    norm_segs, had_bad = _resolve_url_segments(path_only)
    if len(norm_segs) < 2 or norm_segs[0].lower() != "automatesthq" or norm_segs[1].lower() != ".github":
        return None
    pa_idx: int | None = None
    for i in range(2, len(norm_segs) - 1):
        if norm_segs[i].lower() == "profile" and norm_segs[i + 1].lower() == "assets":
            pa_idx = i
            break
    if pa_idx is not None:
        ref = "/".join(norm_segs[2:pa_idx])
        prof_pos = path_only.lower().find("profile")
        m_tail = _ASSETS_TAIL_RE.search(path_only, prof_pos) if prof_pos != -1 else _ASSETS_TAIL_RE.search(path_only)
        if m_tail is not None:
            sep_after, raw_fname = m_tail.group(1), m_tail.group(2)
            prefix = path_only[: m_tail.start() + len("assets") + len(sep_after)]
            bad_prefix = prefix.lower() != f"/automatesthq/.github/{ref}/profile/assets/".lower()
            return ref, raw_fname, bad_prefix
        return ref, "/".join(norm_segs[pa_idx + 2 :]), True
    decoded_segs = [s for s in _decode_percent_path(path_only.replace("\\", "/")).replace("\\", "/").split("/") if s]
    low_dec = [s.lower() for s in decoded_segs]
    if "profile" in low_dec:
        p_idx = low_dec.index("profile")
        if "assets" in low_dec[p_idx + 1 :]:
            ref = "/".join(decoded_segs[2:p_idx]) if p_idx >= 2 else ""
            prof_pos = path_only.lower().find("profile")
            m_tail = _ASSETS_TAIL_RE.search(path_only, prof_pos) if prof_pos != -1 else _ASSETS_TAIL_RE.search(path_only)
            if m_tail is not None:
                sep_after, raw_fname = m_tail.group(1), m_tail.group(2)
                prefix = path_only[: m_tail.start() + len("assets") + len(sep_after)]
                bad_prefix = prefix.lower() != f"/automatesthq/.github/{ref}/profile/assets/".lower()
                return ref, raw_fname, bad_prefix
            return ref, path_only, True
    return None


def _parse_local_asset_ref(dot_sep: str | None, raw_tok: str) -> tuple[str, bool, str] | None:
    display = f".{dot_sep}{raw_tok}" if dot_sep is not None else raw_tok
    norm_segs, _ = _resolve_url_segments(raw_tok)
    has_norm_pa = len(norm_segs) >= 2 and norm_segs[0].lower() == "profile" and norm_segs[1].lower() == "assets"
    decoded_segs = [s.lower() for s in _decode_percent_path(raw_tok.replace("\\", "/")).replace("\\", "/").split("/") if s]
    has_raw_pa = len(decoded_segs) >= 2 and decoded_segs[0] == "profile" and "assets" in decoded_segs[1:]
    if not has_norm_pa and not has_raw_pa:
        return None
    m_tail = _ASSETS_TAIL_RE.search(raw_tok)
    if m_tail is not None:
        sep_after, raw_fname = m_tail.group(1), m_tail.group(2)
        prefix = raw_tok[: m_tail.start() + len("assets") + len(sep_after)]
        bad_prefix = (dot_sep is not None and dot_sep != "/") or prefix.lower() != "profile/assets/"
        return raw_fname, bad_prefix, display
    return "/".join(norm_segs[2:]), True, display


def _check_asset_ref_path(
    doc_rel: str,
    raw_fname: str,
    assets: Path,
    assets_base: Path,
    *,
    is_local: bool,
    bad_prefix_sep: bool = False,
) -> list[str]:
    errs: list[str] = []
    ref_kind = "local asset reference" if is_local else "asset reference"
    norm = raw_fname.replace("\\", "/")
    raw_segs = norm.split("/")
    if bad_prefix_sep or "\\" in raw_fname or "//" in raw_fname or raw_fname.startswith("/") or raw_fname.endswith("/") or "." in raw_segs:
        errs.append(f"{doc_rel}: non-canonical {ref_kind} {raw_fname}")
    if "%" in raw_fname:
        decoded = _decode_percent_path(norm).replace("\\", "/")
        dec_segs = decoded.split("/")
        if "%" in decoded or "\x00" in decoded or ".." in dec_segs or "." in dec_segs or decoded.startswith("/") or "//" in decoded:
            errs.append(f"{doc_rel}: forbidden percent-encoded {ref_kind} {raw_fname}")
        else:
            errs.append(f"{doc_rel}: non-canonical percent-encoded {ref_kind} {raw_fname}")
        norm = decoded
    if "\x00" in norm or norm.startswith("/") or ".." in norm.split("/"):
        errs.append(f"{doc_rel}: broken {ref_kind} {raw_fname}")
        return errs
    _, a_err = _read_contained_bytes(assets / norm, assets_base, f"{doc_rel}: {ref_kind} {raw_fname}")
    if a_err is not None:
        errs.append(f"{doc_rel}: broken {ref_kind} {raw_fname}")
    return errs


def _read_contained_bytes(path: Path, base: Path, label: str) -> tuple[bytes | None, str | None]:
    try:
        if path.is_symlink() or not path.is_file():
            return None, f"{label}: missing or symlink"
        if not path.resolve().is_relative_to(base):
            return None, f"{label}: escapes repository root"
        return path.read_bytes(), None
    except (OSError, ValueError) as exc:
        return None, f"{label}: unreadable ({exc})"


def check_brain_sig_banners(root: Path, brain_root: Path) -> list[str]:
    """Verify hosted pinned PNGs match automatest-brain identity/{out,signature}/ and manifest.json."""
    errors: list[str] = []
    if not brain_root.is_dir():
        return [f"brain directory missing: {brain_root}"]
    assets = root / "profile" / "assets"
    id_dir = brain_root / "brand" / "automatest" / "identity"
    manifest_path = id_dir / "out" / "manifest.json"
    tracked_brain_files = {brain_fname for _, brain_fname in CROSS_REPO_BRAIN_ASSETS.values()}
    manifest_entries: dict[str, dict[str, object]] = {}
    manifest_ok = False
    manifest_raw, m_err = _read_contained_bytes(manifest_path, brain_root, f"brain manifest ({manifest_path})")
    if m_err is not None:
        errors.append(m_err)
    elif manifest_raw is not None:
        try:
            manifest = json.loads(manifest_raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            errors.append(f"brain manifest unreadable ({exc}): {manifest_path}")
        else:
            if not isinstance(manifest, dict) or not isinstance(manifest.get("assets"), list):
                errors.append(f"brain manifest invalid structure: {manifest_path}")
            else:
                manifest_ok = True
                for entry in manifest["assets"]:
                    if not isinstance(entry, dict):
                        continue
                    fname = entry.get("file")
                    if fname in tracked_brain_files:
                        if fname in manifest_entries:
                            errors.append(f"brain identity/out/manifest.json: duplicate entry for {fname}")
                        else:
                            manifest_entries[fname] = entry

    for name, (subdirs, brain_fname) in CROSS_REPO_BRAIN_ASSETS.items():
        hosted_data, h_err = _read_contained_bytes(assets / name, root, f"profile/assets/{name}")
        if h_err is not None or hosted_data is None:
            errors.append(h_err or f"profile/assets/{name}: missing for cross-repo check")
            continue
        hosted_sha = hashlib.sha256(hosted_data).hexdigest()
        for sub in subdirs:
            src_data, s_err = _read_contained_bytes(id_dir / sub / brain_fname, brain_root, f"brain identity/{sub}/{brain_fname}")
            if s_err is not None or src_data is None:
                errors.append(s_err or f"brain identity/{sub}/{brain_fname}: missing")
                continue
            src_sha = hashlib.sha256(src_data).hexdigest()
            if src_sha != hosted_sha:
                errors.append(
                    f"profile/assets/{name}: SHA-256 drift vs brain identity/{sub}/{brain_fname} "
                    f"({hosted_sha[:12]} != {src_sha[:12]})"
                )
        if not manifest_ok:
            continue
        entry = manifest_entries.get(brain_fname)
        if entry is None:
            errors.append(f"brain identity/out/manifest.json: missing entry for {brain_fname}")
            continue
        raw_sha = entry.get("sha256")
        if not isinstance(raw_sha, str) or not _SHA256_HEX_RE.match(raw_sha):
            errors.append(f"brain identity/out/manifest.json: invalid sha256 for {brain_fname}")
        elif raw_sha.lower() != hosted_sha:
            errors.append(
                f"profile/assets/{name}: SHA-256 drift vs brain manifest.json ({hosted_sha[:12]} != {raw_sha.lower()[:12]})"
            )
        if "bytes" in entry:
            mbytes = entry["bytes"]
            if isinstance(mbytes, bool) or not isinstance(mbytes, int) or mbytes != len(hosted_data):
                errors.append(f"brain identity/out/manifest.json: byte count mismatch for {brain_fname} ({mbytes!r} != {len(hosted_data)})")
        exp_dims = EXPECTED_PNG_DIMS.get(name)
        if exp_dims is not None:
            for dim_key, exp_val in (("width", exp_dims[0]), ("height", exp_dims[1])):
                if dim_key in entry:
                    dval = entry[dim_key]
                    if isinstance(dval, bool) or not isinstance(dval, int) or dval != exp_val:
                        errors.append(f"brain identity/out/manifest.json: {dim_key} mismatch for {brain_fname} ({dval!r} != {exp_val})")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--brain-dir", type=Path, default=None, help="Optional local automatest-brain checkout to verify pinned PNG SHA-256 parity.")
    ap.add_argument("--write-manifest", action="store_true", help="Write deterministic profile/assets/asset-manifest.json before validating.")
    args = ap.parse_args()
    repo_root = args.root.resolve()
    if args.write_manifest:
        pre_errors = check_repo(repo_root, check_manifest=False)
        if pre_errors:
            print(f"BRAND_ASSETS_FAIL ({len(pre_errors)}):", file=sys.stderr)
            for err in pre_errors:
                print(f"  - {err}", file=sys.stderr)
            return 1
        manifest_path = repo_root / "profile" / "assets" / ASSET_MANIFEST_FILE
        if manifest_path.is_symlink():
            print(f"BRAND_ASSETS_FAIL (1):\n  - profile/assets/{ASSET_MANIFEST_FILE}: symlink is not allowed", file=sys.stderr)
            return 1
        manifest_payload = build_asset_manifest(repo_root)
        manifest_path.write_text(json.dumps(manifest_payload, indent=2) + "\n", encoding="utf-8")
    errors = check_repo(repo_root)
    if args.brain_dir is not None:
        errors.extend(check_brain_sig_banners(repo_root, args.brain_dir.resolve()))
    if errors:
        print(f"BRAND_ASSETS_FAIL ({len(errors)}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    parity = "brain PNG parity verified" if args.brain_dir is not None else "brain PNG parity skipped; pass --brain-dir"
    print(f"BRAND_ASSETS_PASS: SVG XML, caliber-v1, lockup clearance, palette partition, PNG/manifest SHA-256 parity & Zero-CLS README verified ({parity}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
