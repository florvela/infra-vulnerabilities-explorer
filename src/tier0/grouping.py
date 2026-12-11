"""Group findings into diagram components (auto + infra-YAML rules) and
deduplicate the vulnerabilities inside each component.

A *component* is a box in the diagram. Findings bind to components either by an
explicit rule in the infra YAML (first matching rule wins) or, failing that, by
the automatic grouping: by detected app, or by ``<service> fleet`` for opaque
services such as EC2/CloudFront.

Vulnerabilities inside a component are deduplicated by CVE (or title), keeping a
per-environment count of affected resources so the viewer's environment filter
can recompute totals without reprocessing.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from tier0.model import (
    DEFAULT_LEVEL_FALLBACK,
    DEFAULT_LEVELS,
    DEFAULT_SERVICE_LEVEL,
    Finding,
    Level,
    severity_rank,
    worst_severity,
)


# ---------------------------------------------------------------------------
# Rule matching
# ---------------------------------------------------------------------------
def _match_rule(finding: Finding, match: Dict) -> bool:
    """True if the finding satisfies every key present in a match block."""
    if not match:
        return False
    for key, value in match.items():
        if value is None:
            continue
        if key == "account":
            v = str(value).lower()
            if v not in finding.account.lower() and v != finding.account_id.lower():
                return False
        elif key == "account_id":
            if str(value) != finding.account_id:
                return False
        elif key == "service":
            if str(value).lower() != finding.service:
                return False
        elif key == "app":
            if finding.app is None or str(value).lower() != finding.app.lower():
                return False
        elif key == "environment":
            if str(value).lower() != finding.environment.lower():
                return False
        elif key == "arn_contains":
            if str(value).lower() not in finding.resource.lower():
                return False
        elif key == "title_contains":
            if str(value).lower() not in finding.title.lower():
                return False
        elif key == "tag":
            tags = finding.tags or {}
            for tk, tv in dict(value).items():
                if str(tags.get(tk, "")).lower() != str(tv).lower():
                    return False
        else:
            # Unknown match key -> be strict and fail, so typos are visible.
            return False
    return True


# ---------------------------------------------------------------------------
# Auto grouping
# ---------------------------------------------------------------------------
# Services whose resource names are real "apps" worth their own node. Other
# services (cloudwatch alarms, config, iam, ...) carry per-item names that would
# explode into noise, so they are grouped into a single per-service fleet.
APP_GROUPING_SERVICES = {
    "ecr",
    "ecs",
    "lambda",
    "s3",
    "rds",
    "elasticache",
    "dynamodb",
    "eks",
    "elasticbeanstalk",
}


def _auto_component(finding: Finding) -> Dict[str, str]:
    """Return {id, label} for the auto component a finding belongs to."""
    if finding.app and finding.service in APP_GROUPING_SERVICES:
        return {"id": f"app:{finding.app}", "label": finding.app}
    service = finding.service or "unknown"
    return {"id": f"fleet:{service}", "label": f"{service.upper()} Fleet"}


def _auto_level_for_services(services: set) -> str:
    """Pick the most-exposed default level across a component's services."""
    order_by_id = {lvl.id: lvl.order for lvl in DEFAULT_LEVELS}
    best_id = DEFAULT_LEVEL_FALLBACK
    best_order = order_by_id.get(DEFAULT_LEVEL_FALLBACK, 99)
    for svc in services:
        lvl_id = DEFAULT_SERVICE_LEVEL.get(svc, DEFAULT_LEVEL_FALLBACK)
        order = order_by_id.get(lvl_id, 99)
        if order < best_order:
            best_order, best_id = order, lvl_id
    return best_id


# ---------------------------------------------------------------------------
# Dedup
# ---------------------------------------------------------------------------
class _IssueAccumulator:
    """Collapses findings sharing a dedup key into one issue, keeping the list
    of affected resources so the viewer can show concrete remediation targets."""

    # Cap the resource list embedded per issue to keep the HTML bounded on very
    # large datasets. The true count is always reported via total_affected.
    MAX_RESOURCES = 500

    def __init__(self) -> None:
        self.key = ""
        self.title = ""
        self.cve: Optional[str] = None
        self.severity = ""
        self.last_updated = ""
        self.description = ""
        self.remediation = ""
        self.remediation_url = ""
        # distinct resource ARN -> details
        self._resources: Dict[str, Dict] = {}

    def add(self, f: Finding) -> None:
        if not self.key:
            self.key = f.dedup_key()
            self.title = f.title
            self.cve = f.cve
        self.severity = worst_severity(self.severity or None, f.severity)
        if f.updated > self.last_updated:
            self.last_updated = f.updated
        if not self.description and f.description:
            self.description = f.description
        if not self.remediation and f.remediation:
            self.remediation = f.remediation
        if not self.remediation_url and f.remediation_url:
            self.remediation_url = f.remediation_url

        rk = f.resource or f.resource_name or "(unknown)"
        prev = self._resources.get(rk)
        if prev is None:
            self._resources[rk] = {
                "name": f.resource_name or rk,
                "account": f.account,
                "environment": f.environment,
                "region": f.region,
                "updated": (f.updated or "")[:10],  # date only; keeps HTML light
            }
        else:
            upd = (f.updated or "")[:10]
            if upd > prev["updated"]:
                prev["updated"] = upd

    def to_dict(self) -> Dict:
        resources = sorted(
            self._resources.values(), key=lambda r: (r["environment"], r["name"])
        )
        by_env: Dict[str, int] = {}
        for r in resources:
            by_env[r["environment"]] = by_env.get(r["environment"], 0) + 1

        total = len(resources)
        shown = resources[: self.MAX_RESOURCES]
        out = {
            "key": self.key,
            "title": self.title,
            "cve": self.cve,
            "severity": self.severity,
            "by_environment": by_env,
            "total_affected": total,
            "last_updated": self.last_updated,
            "resources": shown,
            "resources_truncated": total > len(shown),
        }
        if self.description:
            out["description"] = self.description
        if self.remediation:
            out["remediation"] = self.remediation
        if self.remediation_url:
            out["remediation_url"] = self.remediation_url
        return out


class _ComponentBuilder:
    def __init__(self, cid: str, label: str, level: Optional[str]) -> None:
        self.id = cid
        self.label = label
        self.level = level  # may be None for auto (resolved later)
        self.pos: Optional[Dict[str, float]] = None
        self.services: set = set()
        self.apps: set = set()
        self.raw_count = 0
        self._issues: Dict[str, _IssueAccumulator] = {}

    def add(self, f: Finding) -> None:
        self.raw_count += 1
        if f.service:
            self.services.add(f.service)
        if f.app:
            self.apps.add(f.app)
        acc = self._issues.get(f.dedup_key())
        if acc is None:
            acc = _IssueAccumulator()
            self._issues[f.dedup_key()] = acc
        acc.add(f)

    def to_dict(self) -> Dict:
        issues = [a.to_dict() for a in self._issues.values()]
        # Most severe first, then by number of affected resources.
        issues.sort(key=lambda i: (severity_rank(i["severity"]), -i["total_affected"]))
        level = self.level or _auto_level_for_services(self.services)
        comp = {
            "id": self.id,
            "label": self.label,
            "level": level,
            "services": sorted(self.services),
            "apps": sorted(self.apps),
            "raw_count": self.raw_count,
            "issue_count": len(issues),
            "issues": issues,
        }
        if self.pos:
            comp["pos"] = self.pos
        return comp


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def build_components(
    findings: List[Finding], infra: Optional[Dict] = None
) -> Dict:
    """Bind findings to components and return the serializable diagram body.

    Returns ``{levels, components, connections}``.
    """
    infra = infra or {}
    levels = _resolve_levels(infra)
    valid_level_ids = {lvl["id"] for lvl in levels}

    # Pre-build components declared in the infra YAML (preserve order).
    builders: Dict[str, _ComponentBuilder] = {}
    rules: List[Dict] = []
    for comp in infra.get("components", []) or []:
        cid = comp["id"]
        level = comp.get("level")
        if level and level not in valid_level_ids:
            level = None
        b = _ComponentBuilder(cid, comp.get("label", cid), level)
        if comp.get("pos"):
            b.pos = {
                "x": float(comp["pos"].get("x", 0)),
                "y": float(comp["pos"].get("y", 0)),
            }
        builders[cid] = b
        if comp.get("match"):
            rules.append({"id": cid, "match": comp["match"]})

    # Bind each finding: first matching rule wins, else auto.
    for f in findings:
        target_id = None
        for rule in rules:
            if _match_rule(f, rule["match"]):
                target_id = rule["id"]
                break
        if target_id is None:
            auto = _auto_component(f)
            target_id = auto["id"]
            if target_id not in builders:
                builders[target_id] = _ComponentBuilder(target_id, auto["label"], None)
        builders[target_id].add(f)

    # Drop empty declared components (rules that matched nothing still render
    # as empty boxes, which is useful; but auto ones can't be empty).
    components = [b.to_dict() for b in builders.values()]

    return {
        "levels": levels,
        "components": components,
        "connections": _resolve_connections(infra, builders),
    }


def _resolve_levels(infra: Dict) -> List[Dict]:
    raw = infra.get("levels")
    if not raw:
        return [{"id": l.id, "label": l.label, "order": l.order} for l in DEFAULT_LEVELS]
    levels = []
    for order, lvl in enumerate(raw):
        levels.append({"id": lvl["id"], "label": lvl.get("label", lvl["id"]), "order": order})
    return levels


def _resolve_connections(infra: Dict, builders: Dict[str, _ComponentBuilder]) -> List[List[str]]:
    conns = []
    for pair in infra.get("connections", []) or []:
        if len(pair) == 2 and pair[0] in builders and pair[1] in builders:
            conns.append([pair[0], pair[1]])
    return conns
