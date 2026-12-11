"""Core data model and shared constants for Tier0."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------
# Canonical severity ordering, most severe first. Robust to exports that only
# carry a subset (e.g. the current one is HIGH + CRITICAL only).
SEVERITY_ORDER: List[str] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
_SEVERITY_RANK: Dict[str, int] = {s: i for i, s in enumerate(SEVERITY_ORDER)}


def normalize_severity(value: str) -> str:
    """Upper-case a severity string, mapping common synonyms to the canon."""
    v = (value or "").strip().upper()
    aliases = {
        "INFO": "INFORMATIONAL",
        "INFORMATIONAL": "INFORMATIONAL",
        "CRIT": "CRITICAL",
    }
    return aliases.get(v, v)


def severity_rank(value: str) -> int:
    """Lower rank == more severe. Unknown severities sort last."""
    return _SEVERITY_RANK.get(normalize_severity(value), len(SEVERITY_ORDER))


def worst_severity(a: Optional[str], b: Optional[str]) -> str:
    """Return the more severe of two severity strings."""
    if a is None:
        return normalize_severity(b or "")
    if b is None:
        return normalize_severity(a or "")
    return a if severity_rank(a) <= severity_rank(b) else b


# ---------------------------------------------------------------------------
# Exposure levels (top = most exposed)
# ---------------------------------------------------------------------------
@dataclass
class Level:
    id: str
    label: str
    order: int  # 0 = top / most exposed


DEFAULT_LEVELS: List[Level] = [
    Level("internet", "Internet-exposed", 0),
    Level("edge", "Edge / Load balancers", 1),
    Level("app", "Application / Compute", 2),
    Level("data", "Data", 3),
    Level("mgmt", "Management / Internal", 4),
]

# Default service -> level id mapping used by auto grouping.
# S3 public vs private cannot be told from the ARN, so it defaults to `edge`
# and the infra YAML can move it.
DEFAULT_SERVICE_LEVEL: Dict[str, str] = {
    # internet
    "cloudfront": "internet",
    "elasticloadbalancing": "internet",
    "elb": "internet",
    "apigateway": "internet",
    "route53": "internet",
    "globalaccelerator": "internet",
    # edge
    "s3": "edge",
    "ec2": "edge",
    "waf": "edge",
    "wafv2": "edge",
    # app
    "ecs": "app",
    "lambda": "app",
    "ecr": "app",
    "eks": "app",
    "elasticbeanstalk": "app",
    # data
    "rds": "data",
    "elasticache": "data",
    "dynamodb": "data",
    "redshift": "data",
    "efs": "data",
    # mgmt
    "cloudwatch": "mgmt",
    "config": "mgmt",
    "guardduty": "mgmt",
    "iam": "mgmt",
    "kms": "mgmt",
    "sns": "mgmt",
    "sqs": "mgmt",
    "account": "mgmt",
}

DEFAULT_LEVEL_FALLBACK = "mgmt"


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    """One normalized vulnerability finding (one row of an export)."""

    # Raw / mapped columns
    account: str = ""
    account_id: str = ""
    region: str = ""
    severity: str = ""
    title: str = ""
    product: str = ""
    resource: str = ""  # the raw ARN
    compliance: str = ""
    first_observed: str = ""
    updated: str = ""

    # Derived (populated by arn.enrich_finding)
    service: str = ""
    resource_type: str = ""
    resource_name: str = ""
    app: Optional[str] = None
    environment: str = "UNKNOWN"
    cve: Optional[str] = None
    tags: Optional[Dict[str, str]] = None

    # Optional remediation context (present only if the export includes it).
    description: str = ""
    remediation: str = ""
    remediation_url: str = ""

    def dedup_key(self) -> str:
        """Key used to collapse duplicate findings within a component.

        Prefer the CVE (package-level findings repeat across ephemeral
        instances); otherwise fall back to the title.
        """
        return self.cve or self.title
