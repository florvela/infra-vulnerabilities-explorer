"""Grouping: dedup by CVE, severity ordering, per-environment counts, rules."""
from tier0.arn import enrich_finding
from tier0.grouping import build_components
from tier0.model import Finding


def _f(account, severity, title, resource):
    return enrich_finding(Finding(account=account, severity=severity, title=title, resource=resource))


def _ec2(account, instance, cve):
    return _f(account, "HIGH", f"{cve} - kernel",
              f"arn:aws:ec2:us-east-1:111:instance/{instance}")


def test_dedup_by_cve_counts_distinct_instances():
    # Same CVE across 3 ephemeral instances in PROD + 1 in Staging.
    findings = [
        _ec2("SOCIALNET VALIDA PROD", "i-aaa", "CVE-2026-0001"),
        _ec2("SOCIALNET VALIDA PROD", "i-bbb", "CVE-2026-0001"),
        _ec2("SOCIALNET VALIDA PROD", "i-aaa", "CVE-2026-0001"),  # duplicate row, same instance
        _ec2("Servicios Staging", "i-ccc", "CVE-2026-0001"),
    ]
    body = build_components(findings, infra=None)
    comps = {c["id"]: c for c in body["components"]}
    fleet = comps["fleet:ec2"]
    assert fleet["issue_count"] == 1  # one CVE
    issue = fleet["issues"][0]
    assert issue["cve"] == "CVE-2026-0001"
    assert issue["by_environment"] == {"PROD": 2, "Staging": 1}  # distinct instances per env
    assert issue["total_affected"] == 3


def test_severity_ordering_within_component():
    findings = [
        _f("acct PROD", "HIGH", "CVE-2026-0002 - a", "arn:aws:ecr:us-east-1:1:repository/app-prod/sha256:x"),
        _f("acct PROD", "CRITICAL", "CVE-2026-0003 - b", "arn:aws:ecr:us-east-1:1:repository/app-prod/sha256:y"),
    ]
    body = build_components(findings, infra=None)
    comp = body["components"][0]
    assert comp["issues"][0]["severity"] == "CRITICAL"
    assert comp["issues"][1]["severity"] == "HIGH"


def test_rules_bind_and_level_assigned():
    infra = {
        "levels": [
            {"id": "edge", "label": "Edge"},
            {"id": "data", "label": "Data"},
        ],
        "components": [
            {"id": "db", "label": "RDS", "level": "data", "match": {"service": "rds"}},
            {"id": "fleet", "label": "EC2", "level": "edge", "match": {"service": "ec2"}},
        ],
        "connections": [["fleet", "db"]],
    }
    findings = [
        _ec2("acct PROD", "i-aaa", "CVE-2026-0001"),
        _f("acct PROD", "HIGH", "Backups off", "arn:aws:rds:us-east-1:1:db:valida-prod"),
    ]
    body = build_components(findings, infra)
    comps = {c["id"]: c for c in body["components"]}
    assert comps["db"]["level"] == "data"
    assert comps["fleet"]["level"] == "edge"
    assert comps["db"]["issue_count"] == 1
    assert comps["fleet"]["issue_count"] == 1
    assert body["connections"] == [["fleet", "db"]]


def test_first_matching_rule_wins():
    infra = {
        "components": [
            {"id": "facetec", "label": "Facetec", "level": "app", "match": {"app": "facetec"}},
            {"id": "all-ecr", "label": "ECR", "level": "app", "match": {"service": "ecr"}},
        ],
    }
    f = _f("acct PROD", "HIGH", "CVE-2026-9 - x",
           "arn:aws:ecr:us-east-1:1:repository/facetec-prod-server/sha256:z")
    body = build_components([f], infra)
    comps = {c["id"]: c for c in body["components"]}
    assert comps["facetec"]["issue_count"] == 1
    assert comps["all-ecr"]["issue_count"] == 0  # facetec rule matched first


def test_auto_app_groups_across_services():
    findings = [
        _f("acct PROD", "HIGH", "x", "arn:aws:ecr:us-east-1:1:repository/facetec-prod/sha256:a"),
        _f("acct PROD", "HIGH", "y", "arn:aws:s3:::facetec-prod-bucket"),
    ]
    body = build_components(findings, infra=None)
    comps = {c["id"]: c for c in body["components"]}
    assert "app:facetec" in comps
    assert set(comps["app:facetec"]["services"]) == {"ecr", "s3"}
    # most-exposed level among {ecr: app, s3: edge} -> edge
    assert comps["app:facetec"]["level"] == "edge"
