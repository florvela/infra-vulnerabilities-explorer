"""ARN parsing and heuristics to enrich findings.

Extracts the AWS service, resource type and a human-meaningful resource name
from an ARN, plus derived attributes: the "app" token, the environment
(PROD/Staging/QA/DEV), and any CVE referenced in the title.

Design notes grounded in the real data:
  * EC2 and CloudFront ARNs carry only opaque, ephemeral IDs (auto-scaler
    instance ids, distribution ids) -> no app token.
  * ECR/ECS/Lambda/S3/RDS/ElastiCache/CloudWatch carry useful names
    (facetec-prod-server, valida-v5-production-galicia, cache-valida).
"""
from __future__ import annotations

import re
from typing import Dict, Optional, Tuple

from tier0.env_rules import (
    ACCOUNT_ENVIRONMENT,
    ENV_KEYWORDS,
    ENVIRONMENT_RULES,
    UNKNOWN_ENVIRONMENT,
)
from tier0.model import Finding

# Services whose resource names are opaque IDs we cannot group into apps.
OPAQUE_SERVICES = {"ec2", "cloudfront"}

# Tokens that mark the boundary between an app name and an environment/version
# qualifier (sourced from env_rules so there is one place to edit).
_ENV_TOKENS = ENV_KEYWORDS

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_VERSION_RE = re.compile(r"^v?\d+$")

# Environment detection patterns, built from env_rules.ENVIRONMENT_RULES.
# Keywords are joined into a word-boundary regex, checked in priority order.
def _compile_env_patterns():
    patterns = []
    for label, keywords in ENVIRONMENT_RULES:
        alt = "|".join(re.escape(k) for k in keywords)
        patterns.append((label, re.compile(r"\b(" + alt + r")\b", re.IGNORECASE)))
    return patterns


_ENV_PATTERNS = _compile_env_patterns()


def parse_arn(arn: str) -> Dict[str, str]:
    """Parse an ARN into service / region / account_id / resource_type / name.

    Handles the standard ``arn:partition:service:region:account:resource`` form
    (resource being ``type/name``, ``type:name`` or ``name``) as well as the
    Security Hub account pseudo-ARN ``AWS::::Account:<id>``.
    """
    out = {
        "service": "",
        "region": "",
        "account_id": "",
        "resource_type": "",
        "resource_name": "",
    }
    arn = (arn or "").strip()
    if not arn:
        return out

    if arn.startswith("arn:"):
        parts = arn.split(":", 5)  # arn, partition, service, region, account, resource
        if len(parts) > 2:
            out["service"] = parts[2].lower()
        if len(parts) > 3:
            out["region"] = parts[3]
        if len(parts) > 4:
            out["account_id"] = parts[4]
        resource = parts[5] if len(parts) > 5 else ""
        out["resource_type"], out["resource_name"] = _split_resource(resource)
        return out

    # Security Hub account rows: "AWS::::Account:019419901195"
    if arn.lower().startswith("aws::::account") or "account:" in arn.lower():
        out["service"] = "account"
        out["resource_type"] = "account"
        out["resource_name"] = arn.rsplit(":", 1)[-1]
        out["account_id"] = out["resource_name"]
        return out

    # Unknown shape: keep the whole thing as the name.
    out["resource_name"] = arn
    return out


def _split_resource(resource: str) -> Tuple[str, str]:
    """Split a resource segment into (type, name), keeping only the first,
    meaningful name path element and dropping digests / revisions.

    Examples::

        instance/i-034b...                      -> (instance, i-034b...)
        repository/api-dni-prod/sha256:...       -> (repository, api-dni-prod)
        task-definition/valida-prod-web-cmf:4    -> (task-definition, valida-prod-web-cmf)
        function:vapor-valida-v5-bna-proxy:$LATEST -> (function, vapor-valida-v5-bna-proxy)
        db:valida-v5-production-galicia          -> (db, valida-v5-production-galicia)
        my-bucket-name                           -> ("", my-bucket-name)
    """
    if not resource:
        return "", ""

    slash = resource.find("/")
    colon = resource.find(":")

    if slash == -1 and colon == -1:
        return "", resource

    # Choose the earliest delimiter as the type separator.
    if colon == -1 or (slash != -1 and slash < colon):
        rtype, rest = resource.split("/", 1)
    else:
        rtype, rest = resource.split(":", 1)

    name = rest.split("/", 1)[0].split(":", 1)[0]
    return rtype, name


def detect_app(service: str, resource_name: str) -> Optional[str]:
    """Derive an app token from a resource name, or None for opaque services.

    The app is the portion of the name before the first environment or version
    token: ``facetec-prod-server`` -> ``facetec``, ``api-dni-prod`` ->
    ``api-dni``, ``valida-v5-production-galicia`` -> ``valida``. When no such
    boundary exists the whole normalized name is used (the infra YAML refines).
    """
    if service in OPAQUE_SERVICES:
        return None
    name = (resource_name or "").strip().lower()
    if not name:
        return None

    tokens = [t for t in re.split(r"[-_/.]", name) if t]
    if not tokens:
        return None

    kept = []
    for tok in tokens:
        if tok in _ENV_TOKENS or _VERSION_RE.match(tok):
            break
        kept.append(tok)

    if not kept:
        # Name starts with an env/version token; fall back to the full name.
        return name
    return "-".join(kept)


def detect_environment(account: str, resource_name: str = "", account_id: str = "") -> str:
    """Detect the environment.

    1. An explicit ACCOUNT_ENVIRONMENT override (by account name or id) wins.
    2. Otherwise the account name keywords (most reliable).
    3. Otherwise the resource name keywords.
    """
    if account and account in ACCOUNT_ENVIRONMENT:
        return ACCOUNT_ENVIRONMENT[account]
    if account_id and account_id in ACCOUNT_ENVIRONMENT:
        return ACCOUNT_ENVIRONMENT[account_id]
    env = _env_from_text(account)
    if env == UNKNOWN_ENVIRONMENT:
        env = _env_from_text(resource_name)
    return env


def _env_from_text(text: str) -> str:
    text = text or ""
    for label, pattern in _ENV_PATTERNS:
        if pattern.search(text):
            return label
    return UNKNOWN_ENVIRONMENT


def extract_cve(title: str) -> Optional[str]:
    """Return the first CVE id referenced in a title, upper-cased, or None."""
    m = _CVE_RE.search(title or "")
    return m.group(0).upper() if m else None


def enrich_finding(finding: Finding) -> Finding:
    """Populate the derived fields of a Finding from its ARN and title."""
    parsed = parse_arn(finding.resource)
    finding.service = parsed["service"]
    finding.resource_type = parsed["resource_type"]
    finding.resource_name = parsed["resource_name"]
    if not finding.account_id and parsed["account_id"]:
        finding.account_id = parsed["account_id"]
    if not finding.region and parsed["region"]:
        finding.region = parsed["region"]

    finding.app = detect_app(finding.service, finding.resource_name)
    finding.environment = detect_environment(
        finding.account, finding.resource_name, finding.account_id
    )
    finding.cve = extract_cve(finding.title)
    return finding
