"""Orchestrate: findings + optional infra YAML -> serializable diagram dict."""
from __future__ import annotations

import datetime as _dt
import glob
import os
from typing import Dict, List, Optional

from tier0.grouping import build_components
from tier0.model import Finding, SEVERITY_ORDER, severity_rank
from tier0.parser import load_findings


def load_infra(path: Optional[str]) -> Optional[Dict]:
    if not path:
        return None
    import yaml  # local import so the dep is only needed when used

    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _latest_layout_file(layout_path: Optional[str]) -> Optional[str]:
    """Resolve the layout file to apply: an explicit file, or the most recently
    modified ``*.yaml`` / ``*.yml`` in a directory (default ``layouts/``)."""
    if not layout_path:
        return None
    if os.path.isfile(layout_path):
        return layout_path
    if os.path.isdir(layout_path):
        files = glob.glob(os.path.join(layout_path, "*.yaml")) + glob.glob(
            os.path.join(layout_path, "*.yml")
        )
        if not files:
            return None
        return max(files, key=os.path.getmtime)  # newest wins
    return None


def load_layout(layout_path: Optional[str]) -> Optional[Dict]:
    """Load a layout file (as exported by the viewer): node positions and
    connections. Returns ``{path, positions, connections}`` or None."""
    path = _latest_layout_file(layout_path)
    if not path:
        return None
    import yaml

    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}

    positions: Dict[str, Dict[str, float]] = {}
    for comp in data.get("components", []) or []:
        if isinstance(comp, dict) and comp.get("id") and comp.get("pos"):
            positions[comp["id"]] = {
                "x": float(comp["pos"].get("x", 0)),
                "y": float(comp["pos"].get("y", 0)),
            }
    connections = [list(p) for p in (data.get("connections") or []) if len(p) == 2]
    return {"path": path, "positions": positions, "connections": connections}


def _apply_layout(diagram: Dict, layout: Optional[Dict]) -> None:
    """Overlay saved positions/connections onto the built diagram (in place).
    The layout is the user's latest front-end arrangement, so it wins."""
    if not layout:
        return
    positions = layout["positions"]
    for comp in diagram["components"]:
        if comp["id"] in positions:
            comp["pos"] = positions[comp["id"]]
    if layout["connections"]:
        valid = {c["id"] for c in diagram["components"]}
        diagram["connections"] = [
            [a, b] for a, b in layout["connections"] if a in valid and b in valid
        ]
    diagram["layout_source"] = os.path.basename(layout["path"])


def build_diagram(
    hallazgos_paths: List[str],
    infra_path: Optional[str] = None,
    layout_path: Optional[str] = "layouts",
) -> Dict:
    """Build the full diagram dictionary embedded into the viewer."""
    findings: List[Finding] = load_findings(hallazgos_paths)
    infra = load_infra(infra_path)
    body = build_components(findings, infra)

    environments = _environments_present(findings)
    severities = [s for s in SEVERITY_ORDER if _severity_present(findings, s)]

    diagram = {
        "name": (infra or {}).get("name") or "Infrastructure",
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "total_findings": len(findings),
        "environments": environments,
        "severities": severities or list(SEVERITY_ORDER),
        "levels": body["levels"],
        "components": body["components"],
        "connections": body["connections"],
    }

    # Overlay the latest saved layout (positions + connections), if any.
    _apply_layout(diagram, load_layout(layout_path))
    return diagram


def _environments_present(findings: List[Finding]) -> List[str]:
    # Stable, meaningful ordering.
    preferred = ["PROD", "Staging", "QA", "DEV", "TEST", "UNKNOWN"]
    present = {f.environment for f in findings}
    ordered = [e for e in preferred if e in present]
    ordered += sorted(e for e in present if e not in preferred)
    return ordered


def _severity_present(findings: List[Finding], severity: str) -> bool:
    return any(severity_rank(f.severity) == severity_rank(severity) for f in findings)
