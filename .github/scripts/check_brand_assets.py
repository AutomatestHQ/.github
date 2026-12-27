#!/usr/bin/env python3
"""Validate AutomatestHQ/.github Caliber v2.0 SVG, PNG, lockup, and README contracts."""
from __future__ import annotations

import argparse
import colorsys
import hashlib
import json
import math
import re
import struct
import sys
import xml.etree.ElementTree as ET
import zlib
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
BANNED_BADGE_HEXES = frozenset({hx.lstrip("#") for hx in BANNED_LEGACY_HEXES} | {"00796B", "526378"})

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
    "chaos-hub": "Chaos Hub",
    "omg": "One More Game",
}
CALIBER_EXTRA_SVGS: dict[str, tuple[float, float, str]] = {
    "automatest-wordmark-caliber.svg": (1120.0, 240.0, "Automatest"),
    "omg-symbol-primary.svg": (1024.0, 1024.0, "One More Game"),
    "omg-favicon-32.svg": (32.0, 32.0, "One More Game"),
}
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
_SVG_FORBIDDEN_TAGS = frozenset({
    "text", "script", "foreignobject", "image", "style", "use",
    "animate", "set", "feimage", "animatetransform", "animatemotion",
    "animatecolor", "discard", "a",
})
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
_CSS_URL_RE = re.compile(r"url\(\s*(?:\"([^\"]*)\"|'([^']*)'|([^)\s\"']+))\s*\)", re.I)
_FONT_FACE_RE = re.compile(r"@font-face\s*\{([^}]*)\}", re.I | re.S)
COLOR_ATTRS = ("fill", "stroke", "stop-color", "flood-color", "lighting-color", "color", "solid-color", "background", "background-color")
_NON_PAINT_TAGS = frozenset({"title", "desc", "metadata"})
_NON_RENDER_CONTAINERS = frozenset({"defs", "clippath", "mask", "pattern", "symbol"})
_NUM_RE = r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?"
_PATH_TOKEN_RE = re.compile(rf"[A-Za-z]|{_NUM_RE}")
_TF_OP_RE = re.compile(r"([a-zA-Z]+)\s*\(([^)]*)\)")
_URL_FUNC_RE = re.compile(r"url\s*\([^)]*\)", re.I)
_HEX_RE = re.compile(r"#([0-9a-fA-F]{3,8})(?![0-9a-fA-F])")
_FUNC_COLOR_RE = re.compile(r"(rgba?|hsla?)\s*\(([^)]*)\)", re.I)
_SHIELDS_URL_RE = re.compile(r"https?://img\.shields\.io/(?:badge|static/v1)[^\s\"'<>)]*", re.I)
_ASSET_URL_RE = re.compile(r"https://raw\.githubusercontent\.com/AutomatestHQ/\.github/([^\s\"')]+)/profile/assets/([A-Za-z0-9._-]+)")
_LOCAL_ASSET_RE = re.compile(r"(?:^|[\s(\"'=])(?:\./)?profile/assets/([A-Za-z0-9._-]+)")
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


def _parse_num(raw: str) -> float:
    s = raw.strip().lower()
    if s.endswith("px"):
        s = s[:-2].strip()
    return _finite(float(s), raw)


def _parse_transform(tf: str) -> Matrix:
    mat = IDENTITY
    s = (tf or "").strip()
    if not s:
        return mat
    pos = 0
    for m in _TF_OP_RE.finditer(s):
        if s[pos : m.start()].strip():
            raise ValueError(f"unsupported transform syntax {tf!r}")
        pos = m.end()
        op = m.group(1).lower()
        nums = [_finite(float(v), tf) for v in re.split(r"[\s,]+", m.group(2).strip()) if v]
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
    if s[pos:].strip():
        raise ValueError(f"unsupported transform trailing text {tf!r}")
    return mat


def _parse_style(style: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in (style or "").split(";"):
        if ":" in item:
            k, v = item.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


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
        parts = [p.strip() for p in re.split(r"[\s,/]+", m.group(2).strip()) if p.strip()]
        if len(parts) < 3:
            errors.append(f"invalid color {m.group(0)!r}")
            continue
        try:
            alpha = 1.0
            if len(parts) >= 4:
                ap = parts[3]
                alpha = _finite(float(ap[:-1]) / 100.0 if ap.endswith("%") else float(ap), ap)
            if kind.startswith("rgb"):
                rgb = [
                    round(_finite(float(p[:-1]) * 2.55, p)) if p.endswith("%") else round(_finite(float(p), p))
                    for p in parts[:3]
                ]
                r, g, b = (max(0, min(255, c)) for c in rgb)
            else:
                h_raw = _finite(float(re.sub(r"deg$", "", parts[0], flags=re.I)), parts[0])
                hue = (h_raw % 360.0) / 360.0
                sat = _finite(float(parts[1].rstrip("%")), parts[1]) / 100.0
                lig = _finite(float(parts[2].rstrip("%")), parts[2]) / 100.0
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


def _path_bbox(d: str, mat: Matrix) -> tuple[float, float, float, float]:
    toks = _PATH_TOKEN_RE.findall(d)
    xs: list[float] = []
    ys: list[float] = []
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
            nx, ny = _finite(float(toks[i]), d), _finite(float(toks[i + 1]), d)
            i += 2
            cx, cy = (cx + nx, cy + ny) if cmd.islower() else (nx, ny)
            if cmd in ("M", "m"):
                sx, sy = cx, cy
                cmd = "l" if cmd == "m" else "L"
        elif cmd in ("H", "h"):
            nx = _finite(float(toks[i]), d)
            i += 1
            cx = cx + nx if cmd == "h" else nx
        elif cmd in ("V", "v"):
            ny = _finite(float(toks[i]), d)
            i += 1
            cy = cy + ny if cmd == "v" else ny
        else:
            raise ValueError(f"malformed path data near {tok!r}")
        px, py = _apply(mat, cx, cy)
        xs.append(px)
        ys.append(py)
    if not xs:
        raise ValueError("empty path data")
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
            css = re.sub(r"/\*.*?\*/", "", "".join(node.itertext()), flags=re.S)
            cols, c_errs = _normalize_colors(css)
            errors.extend(f"{label} <style>: {ce}" for ce in c_errs)
            for hx in cols:
                errors.extend(_check_color_token(f"{label} <style>", hx, inh_product))
                if is_dark and hx == "#00335C":
                    errors.append(f"{label} <style>: dark SVG must not set #00335C in CSS")
            return
        try:
            loc = _parse_transform(node.attrib.get("transform", ""))
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
            loc = IDENTITY
        cur_mat = _mul(mat, loc)
        st = _parse_style(node.attrib.get("style", ""))
        cur_fill = st.get("fill") or node.attrib.get("fill", inh_fill)
        cur_product = (node.attrib.get("data-product") or inh_product).casefold()
        sw_raw = st.get("stroke-width") or node.attrib.get("stroke-width")
        cur_sw = inh_sw
        if sw_raw is not None:
            try:
                cur_sw = _parse_num(sw_raw)
            except ValueError:
                errors.append(f"{label}: invalid stroke-width {sw_raw!r}")

        color_vals: list[str] = []
        for attr in COLOR_ATTRS:
            if attr in st:
                color_vals.append(st[attr])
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


def _check_lockup_geometry(label: str, root: ET.Element, canvas_w: float, canvas_h: float) -> list[str]:
    errors: list[str] = []
    vb_raw = (root.attrib.get("viewBox") or "").strip()
    try:
        vb = [_finite(float(v), vb_raw) for v in re.split(r"[\s,]+", vb_raw) if v]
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
        sw_raw = st.get("stroke-width") or node.attrib.get("stroke-width")
        cur_sw = inh_sw
        if sw_raw is not None:
            try:
                cur_sw = _parse_num(sw_raw)
            except ValueError:
                errors.append(f"{label}: invalid stroke-width {sw_raw!r}")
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


_SVG_FORBIDDEN_URI_RE = re.compile(r"(?:https?://|//|data:|javascript:|vbscript:|url\s*\()", re.I)
_CSS_BAD_RE = re.compile(r"(?:@import|https?://|//|data:|javascript:|vbscript:|\\)", re.I)
_NON_XML_PI_RE = re.compile(r"<\?(?!xml(?:\s|\?))", re.I)
_SVG_ROOT_TAG = "{http://www.w3.org/2000/svg}svg"


def _check_wide_lockup_geometry(label: str, root: ET.Element, canvas_w: float, canvas_h: float, expected_aria: str) -> list[str]:
    errors: list[str] = []
    if canvas_h != WIDE_LOCKUP_H:
        errors.append(f"{label}: wide lockup height {canvas_h:g} != {int(WIDE_LOCKUP_H)}")
    vb_raw = (root.attrib.get("viewBox") or "").strip()
    try:
        vb = [_finite(float(v), vb_raw) for v in re.split(r"[\s,]+", vb_raw) if v]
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
    try:
        m_tile = _parse_transform(groups[0].attrib.get("transform", ""))
        m_wm = _parse_transform(groups[1].attrib.get("transform", ""))
    except ValueError as exc:
        return errors + [f"{label}: {exc}"]
    tile_rects = [ch for ch in groups[0] if ch.tag.rsplit("}", 1)[-1] == "rect"]
    if not tile_rects or _is_hidden_or_translucent(groups[0]) or _is_hidden_or_translucent(tile_rects[0]):
        return errors + [f"{label}: missing or hidden squircle tile <rect>"]
    try:
        rect_mat = _mul(m_tile, _parse_transform(tile_rects[0].attrib.get("transform", "")))
        _, _, tx1, _ = _rect_bbox(tile_rects[0], rect_mat, canvas_w, canvas_h)
        st = _parse_style(tile_rects[0].attrib.get("style", ""))
        sw = _parse_num(st.get("stroke-width") or tile_rects[0].attrib.get("stroke-width", "0"))
        tile_right = tx1 + (sw * math.hypot(rect_mat[0], rect_mat[2])) / 2.0
    except ValueError as exc:
        return errors + [f"{label}: tile bbox error ({exc})"]
    wm_paths = [ch for ch in groups[1] if ch.tag.rsplit("}", 1)[-1] == "path"]
    if not wm_paths or _is_hidden_or_translucent(groups[1]):
        return errors + [f"{label}: missing or hidden wordmark <path>"]
    wm_left = wm_right = wm_top = wm_bot = None
    for wp in wm_paths:
        try:
            wp_mat = _mul(m_wm, _parse_transform(wp.attrib.get("transform", "")))
            x0, y0, x1, y1 = _path_bbox(wp.attrib.get("d", ""), wp_mat)
            wst = _parse_style(wp.attrib.get("style", ""))
            wsw = _parse_num(wst.get("stroke-width") or wp.attrib.get("stroke-width", "0"))
            pad = (wsw * math.hypot(wp_mat[0], wp_mat[2])) / 2.0
        except ValueError as exc:
            errors.append(f"{label}: wordmark path parse failed ({exc})")
            continue
        x0, x1, y0, y1 = x0 - pad, x1 + pad, y0 - pad, y1 + pad
        wm_left = x0 if wm_left is None else min(wm_left, x0)
        wm_right = x1 if wm_right is None else max(wm_right, x1)
        wm_top = y0 if wm_top is None else min(wm_top, y0)
        wm_bot = y1 if wm_bot is None else max(wm_bot, y1)
    if wm_left is None or wm_right is None or wm_top is None or wm_bot is None:
        errors.append(f"{label}: could not determine wordmark bounds")
    else:
        gap = wm_left - tile_right
        if gap < 67.2:
            errors.append(f"{label}: wide lockup optical gap={gap:.2f}px < 67.2px (0.35H)")
        if wm_right > canvas_w or wm_top < 0.0 or wm_bot > canvas_h:
            errors.append(f"{label}: wordmark overflows canvas (x_max={wm_right:.2f}/{canvas_w:.2f}, y=[{wm_top:.1f},{wm_bot:.1f}]/{canvas_h:.1f})")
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
    if isinstance(manifest, dict) and "pendingUpstream" in manifest:
        errors.append("profile/assets/fonts/caliber-duo-font-manifest.json: unexpected pendingUpstream section after full v1.0.0 sync")
    by_file: dict[str, dict[str, object]] = {}
    ttfs_by_file: dict[str, dict[str, object]] = {}
    for entry in (manifest.get("fonts") or []) if isinstance(manifest, dict) else []:
        if isinstance(entry, dict) and isinstance(entry.get("woff2"), dict):
            w = entry["woff2"]
            wfile = w.get("file")
            if isinstance(wfile, str):
                if wfile in by_file:
                    errors.append(f"profile/assets/fonts/caliber-duo-font-manifest.json: duplicate entry for {wfile}")
                else:
                    by_file[wfile] = w
        if isinstance(entry, dict) and isinstance(entry.get("ttf"), dict):
            t = entry["ttf"]
            tfile = t.get("file")
            if isinstance(tfile, str):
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
            css = _CSS_COMMENT_RE.sub("", css_raw.decode("utf-8"))
        except UnicodeDecodeError as exc:
            errors.append(f"profile/assets/fonts/caliber-duo.css: invalid UTF-8 ({exc})")
        else:
            if _CSS_BAD_RE.search(css):
                errors.append("profile/assets/fonts/caliber-duo.css: forbidden @import, external/active URI, or escape")
            blocks = _FONT_FACE_RE.findall(css)
            outside_ff = _FONT_FACE_RE.sub("", css)
            if _CSS_URL_RE.search(outside_ff):
                errors.append("profile/assets/fonts/caliber-duo.css: url() forbidden outside @font-face")
            block_urls: list[str] = []
            for blk in blocks:
                found = [next(g for g in m.groups() if g is not None) for m in _CSS_URL_RE.finditer(blk)]
                if len(found) != 1:
                    errors.append(f"profile/assets/fonts/caliber-duo.css: @font-face must declare exactly 1 url(), got {found}")
                block_urls.extend(found)
            expected_urls = sorted(f"./{f}" for f in CALIBER_FONTS_EXPECTED)
            if len(blocks) != len(CALIBER_FONTS_EXPECTED) or sorted(block_urls) != expected_urls:
                errors.append(f"profile/assets/fonts/caliber-duo.css: @font-face urls {sorted(block_urls)} != {expected_urls}")
    return errors


def _validate_png(path: Path) -> tuple[tuple[int, int], str]:
    data = path.read_bytes()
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
    try:
        if not zlib.decompress(b"".join(idat_parts)):
            raise ValueError("empty decompressed IDAT payload")
    except zlib.error as exc:
        raise ValueError(f"corrupt IDAT zlib stream ({exc})") from exc
    return dims, hashlib.sha256(data).hexdigest()


def _check_badge_urls(label: str, text: str) -> list[str]:
    errors: list[str] = []
    for url in _SHIELDS_URL_RE.findall(text):
        for hx in sorted(BANNED_BADGE_HEXES):
            pat = re.compile(rf"(?:-|(?:label)?color=(?:%23|#)?){re.escape(hx)}(?:[0-9a-f]{{2}})?(?:\.(?:svg|png)\b|[?&\"')\s]|$)", re.I)
            if pat.search(url):
                errors.append(f"{label}: shields badge uses disallowed hex #{hx} in {url}")
    return errors


def check_repo(root: Path) -> list[str]:
    errors: list[str] = []
    assets = root / "profile" / "assets"
    if not assets.is_dir():
        return [f"missing directory: {assets}"]

    wide_lockups: dict[str, str] = {
        f"{slug}-lockup-{theme}.svg": name
        for slug, name in CALIBER_CANONICAL_NAMES.items()
        for theme in ("light", "dark")
    }
    found_light = sorted(p.name for p in assets.glob("*-lockup-light.svg") if p.is_file() or p.is_symlink())
    found_dark = sorted(p.name for p in assets.glob("*-lockup-dark.svg") if p.is_file() or p.is_symlink())
    exp_light = sorted(f"{slug}-lockup-light.svg" for slug in CALIBER_CANONICAL_NAMES)
    exp_dark = sorted(f"{slug}-lockup-dark.svg" for slug in CALIBER_CANONICAL_NAMES)
    if found_light != exp_light:
        errors.append(f"profile/assets: *-lockup-light.svg set {found_light} != {exp_light}")
    if found_dark != exp_dark:
        errors.append(f"profile/assets: *-lockup-dark.svg set {found_dark} != {exp_dark}")
    for req_svg in CALIBER_EXTRA_SVGS:
        if not (assets / req_svg).is_file():
            errors.append(f"profile/assets/{req_svg}: required Caliber Duo SVG missing")

    svgs = sorted(assets.glob("*.svg"))
    if not svgs:
        errors.append("profile/assets: no SVG files found")
    for svg in svgs:
        label = f"profile/assets/{svg.name}"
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
        canonical_product = ""
        for prefix in ("chaos-hub", "shaft", "chaos", "automatest", "omg"):
            if svg.name.startswith(f"{prefix}-"):
                canonical_product = prefix
                break
        attr_product = xml_root.attrib.get("data-product", "").casefold()
        if canonical_product and attr_product and not (attr_product == canonical_product or attr_product.startswith(f"{canonical_product}-")):
            errors.append(f"{label}: data-product {attr_product!r} mismatches filename brand {canonical_product!r}")
        product = canonical_product or attr_product
        is_dark = "dark" in svg.name.casefold()
        errors.extend(_audit_svg_tree(label, xml_root, product, is_dark, canvas_w, canvas_h))

        if svg.name in wide_lockups:
            errors.extend(_check_caliber_svg_safety(label, text, xml_root))
            errors.extend(_check_wide_lockup_geometry(label, xml_root, canvas_w, canvas_h, wide_lockups[svg.name]))
        elif svg.name in CALIBER_EXTRA_SVGS:
            exp_w, exp_h, exp_aria = CALIBER_EXTRA_SVGS[svg.name]
            errors.extend(_check_caliber_svg_safety(label, text, xml_root))
            if (canvas_w, canvas_h) != (exp_w, exp_h):
                errors.append(f"{label}: dimensions {canvas_w:g}x{canvas_h:g} != {exp_w:g}x{exp_h:g}")
            if xml_root.attrib.get("aria-label") != exp_aria:
                errors.append(f"{label}: aria-label {xml_root.attrib.get('aria-label')!r} != {exp_aria!r}")
        elif svg.name in ("lockup-light.svg", "lockup-dark.svg") or "lockup-" in svg.name:
            if (canvas_w, canvas_h) != (LOCKUP_W, LOCKUP_H):
                errors.append(f"{label}: lockup dimensions {canvas_w:g}x{canvas_h:g} != {int(LOCKUP_W)}x{int(LOCKUP_H)}")
            errors.extend(_check_lockup_geometry(label, xml_root, canvas_w, canvas_h))

    errors.extend(_check_caliber_fonts(root, assets))

    pngs = {p.name: p for p in sorted(assets.glob("*.png"))}
    for name, exp_dims in EXPECTED_PNG_DIMS.items():
        if name not in pngs:
            errors.append(f"profile/assets/{name}: required PNG missing")
            continue
        try:
            got_dims, got_sha = _validate_png(pngs[name])
        except ValueError as exc:
            errors.append(f"profile/assets/{name}: {exc}")
            continue
        if got_dims != exp_dims:
            errors.append(f"profile/assets/{name}: dimensions {got_dims[0]}x{got_dims[1]} != {exp_dims[0]}x{exp_dims[1]}")
        pinned_sha = PINNED_PNG_SHA256.get(name)
        if pinned_sha and got_sha != pinned_sha:
            errors.append(f"profile/assets/{name}: pinned SHA-256 changed ({got_sha[:12]} != {pinned_sha[:12]})")

    hero_l = assets / "hero-light.png"
    hero_b = assets / "automatest-github-hero-banner.png"
    if not hero_l.is_file() or not hero_b.is_file():
        errors.append("profile/assets: missing paired hero-light.png / automatest-github-hero-banner.png")
    elif hero_l.read_bytes() != hero_b.read_bytes():
        errors.append("profile/assets: hero-light.png and automatest-github-hero-banner.png must stay byte-identical")

    for doc_rel in ("README.md", "profile/README.md"):
        doc = root / doc_rel
        if not doc.is_file():
            errors.append(f"{doc_rel}: missing")
            continue
        dtext = doc.read_text(encoding="utf-8")
        if "AUTOMA-TEST" in dtext:
            errors.append(f"{doc_rel}: forbidden legacy AUTOMA-TEST string")
        errors.extend(_scan_text_legacy_hexes(doc_rel, dtext))
        if _hex_pat("#526378").search(dtext):
            errors.append(f"{doc_rel}: parent Automatest doc must not contain #526378")
        errors.extend(_check_badge_urls(doc_rel, dtext))
        for m in _ASSET_URL_RE.finditer(dtext):
            ref, fname = m.group(1), m.group(2)
            if ref != "main":
                errors.append(f"{doc_rel}: raw asset URL uses non-main ref {ref!r} for {fname}")
            if not (assets / fname).is_file():
                errors.append(f"{doc_rel}: broken asset reference {fname}")
        for m in _LOCAL_ASSET_RE.finditer(dtext):
            fname = m.group(1)
            if not (assets / fname).is_file():
                errors.append(f"{doc_rel}: broken local asset reference {fname}")

    return errors


def _read_contained_bytes(path: Path, base: Path, label: str) -> tuple[bytes | None, str | None]:
    try:
        if path.is_symlink() or not path.is_file():
            return None, f"{label}: missing or symlink"
        if not path.resolve().is_relative_to(base):
            return None, f"{label}: escapes repository root"
        return path.read_bytes(), None
    except OSError as exc:
        return None, f"{label}: unreadable ({exc})"


def check_brain_sig_banners(root: Path, brain_root: Path) -> list[str]:
    """Verify hosted sig-banner PNGs match automatest-brain identity/{out,signature}/ and manifest.json."""
    errors: list[str] = []
    if not brain_root.is_dir():
        return [f"brain directory missing: {brain_root}"]
    assets = root / "profile" / "assets"
    id_dir = brain_root / "brand" / "automatest" / "identity"
    manifest_path = id_dir / "out" / "manifest.json"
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
                    if fname in CROSS_REPO_SIG_BANNERS:
                        if fname in manifest_entries:
                            errors.append(f"brain identity/out/manifest.json: duplicate entry for {fname}")
                        else:
                            manifest_entries[fname] = entry

    for name in CROSS_REPO_SIG_BANNERS:
        hosted_data, h_err = _read_contained_bytes(assets / name, root, f"profile/assets/{name}")
        if h_err is not None or hosted_data is None:
            errors.append(h_err or f"profile/assets/{name}: missing for cross-repo check")
            continue
        hosted_sha = hashlib.sha256(hosted_data).hexdigest()
        for sub in ("out", "signature"):
            src_data, s_err = _read_contained_bytes(id_dir / sub / name, brain_root, f"brain identity/{sub}/{name}")
            if s_err is not None or src_data is None:
                errors.append(s_err or f"brain identity/{sub}/{name}: missing")
                continue
            src_sha = hashlib.sha256(src_data).hexdigest()
            if src_sha != hosted_sha:
                errors.append(f"profile/assets/{name}: SHA-256 drift vs brain identity/{sub}/{name} ({hosted_sha[:12]} != {src_sha[:12]})")
        if not manifest_ok:
            continue
        entry = manifest_entries.get(name)
        if entry is None:
            errors.append(f"brain identity/out/manifest.json: missing entry for {name}")
            continue
        raw_sha = entry.get("sha256")
        if not isinstance(raw_sha, str) or not _SHA256_HEX_RE.match(raw_sha):
            errors.append(f"brain identity/out/manifest.json: invalid sha256 for {name}")
        elif raw_sha.lower() != hosted_sha:
            errors.append(f"profile/assets/{name}: SHA-256 drift vs brain manifest.json ({hosted_sha[:12]} != {raw_sha.lower()[:12]})")
        if "bytes" in entry:
            mbytes = entry["bytes"]
            if isinstance(mbytes, bool) or not isinstance(mbytes, int) or mbytes != len(hosted_data):
                errors.append(f"brain identity/out/manifest.json: byte count mismatch for {name} ({mbytes!r} != {len(hosted_data)})")
        exp_dims = EXPECTED_PNG_DIMS.get(name)
        if exp_dims is not None:
            for dim_key, exp_val in (("width", exp_dims[0]), ("height", exp_dims[1])):
                if dim_key in entry:
                    dval = entry[dim_key]
                    if isinstance(dval, bool) or not isinstance(dval, int) or dval != exp_val:
                        errors.append(f"brain identity/out/manifest.json: {dim_key} mismatch for {name} ({dval!r} != {exp_val})")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--brain-dir", type=Path, default=None, help="Optional local automatest-brain checkout to verify sig-banner SHA-256 parity.")
    args = ap.parse_args()
    repo_root = args.root.resolve()
    errors = check_repo(repo_root)
    if args.brain_dir is not None:
        errors.extend(check_brain_sig_banners(repo_root, args.brain_dir.resolve()))
    if errors:
        print(f"BRAND_ASSETS_FAIL ({len(errors)}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    parity = "brain sig-banner parity verified" if args.brain_dir is not None else "brain sig-banner parity skipped; pass --brain-dir"
    print(f"BRAND_ASSETS_PASS: SVG XML, caliber-v1, lockup clearance, palette partition, PNG integrity/pins & README refs verified ({parity}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
