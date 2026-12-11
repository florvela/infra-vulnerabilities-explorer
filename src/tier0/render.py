"""Render a diagram dict into a self-contained offline HTML file."""
from __future__ import annotations

import base64
import json
import os
from typing import Dict

_PLACEHOLDER = "__TIER0_DATA__"
_ICONS_PLACEHOLDER = "__TIER0_ICONS__"


def _find_template() -> str:
    """Locate viewer/template.html relative to this package / repo root."""
    env = os.environ.get("TIER0_TEMPLATE")
    if env and os.path.isfile(env):
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        # repo layout: <root>/viewer/template.html, package at <root>/src/tier0
        os.path.join(here, "..", "..", "viewer", "template.html"),
        os.path.join(here, "..", "viewer", "template.html"),
        os.path.join(os.getcwd(), "viewer", "template.html"),
    ]
    for c in candidates:
        c = os.path.abspath(c)
        if os.path.isfile(c):
            return c
    raise FileNotFoundError(
        "Could not locate viewer/template.html. Set TIER0_TEMPLATE to its path."
    )


def _load_icons(template_path: str) -> Dict[str, str]:
    """Inline every viewer/icons/aws/<service>.svg as a base64 data URI.

    Canvas (Cytoscape) needs an intrinsic size to rasterize an SVG, so we add
    width/height when the file only declares a viewBox.
    """
    icon_dir = os.path.join(os.path.dirname(template_path), "icons", "aws")
    icons: Dict[str, str] = {}
    if not os.path.isdir(icon_dir):
        return icons
    for name in sorted(os.listdir(icon_dir)):
        if not name.endswith(".svg"):
            continue
        with open(os.path.join(icon_dir, name), "r", encoding="utf-8") as fh:
            svg = fh.read()
        if "width=" not in svg.split(">", 1)[0]:
            svg = svg.replace("<svg ", '<svg width="64" height="64" ', 1)
        b64 = base64.b64encode(svg.encode("utf-8")).decode("ascii")
        icons[name[:-4]] = "data:image/svg+xml;base64," + b64
    return icons


def render(diagram: Dict, out_path: str) -> str:
    """Write the diagram into the HTML template at out_path. Returns out_path."""
    template_path = _find_template()
    with open(template_path, "r", encoding="utf-8") as fh:
        template = fh.read()

    # Embed as JSON. Escape '<' to avoid any '</script>' breaking out of the tag.
    data = json.dumps(diagram, ensure_ascii=False).replace("<", "\\u003c")
    if _PLACEHOLDER not in template:
        raise ValueError(f"Template is missing the {_PLACEHOLDER} placeholder.")
    html = template.replace(_PLACEHOLDER, data)
    icons = json.dumps(_load_icons(template_path))
    html = html.replace(_ICONS_PLACEHOLDER, icons)

    out_dir = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(out_dir, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    return out_path
