"""Tests for ARN parsing and derived-field heuristics, using real sample ARNs."""
from tier0 import arn


def test_ec2_instance_opaque():
    p = arn.parse_arn("arn:aws:ec2:us-east-1:019419901195:instance/i-0017faa71bf79501e")
    assert p["service"] == "ec2"
    assert p["region"] == "us-east-1"
    assert p["account_id"] == "019419901195"
    assert p["resource_type"] == "instance"
    assert p["resource_name"] == "i-0017faa71bf79501e"
    assert arn.detect_app("ec2", p["resource_name"]) is None


def test_ecr_repository_drops_digest():
    p = arn.parse_arn(
        "arn:aws:ecr:us-east-1:019419901195:repository/api-dni-prod/sha256:e12c89c1"
    )
    assert p["service"] == "ecr"
    assert p["resource_type"] == "repository"
    assert p["resource_name"] == "api-dni-prod"
    assert arn.detect_app("ecr", "api-dni-prod") == "api-dni"


def test_ecs_task_definition_drops_revision():
    p = arn.parse_arn(
        "arn:aws:ecs:us-east-1:056029200009:task-definition/valida-prod-web-cmf:4"
    )
    assert p["resource_type"] == "task-definition"
    assert p["resource_name"] == "valida-prod-web-cmf"
    assert arn.detect_app("ecs", "valida-prod-web-cmf") == "valida"


def test_lambda_function_colon_separator():
    p = arn.parse_arn(
        "arn:aws:lambda:us-east-1:056029200009:function:vapor-valida-v5-bna-proxy:$LATEST"
    )
    assert p["resource_type"] == "function"
    assert p["resource_name"] == "vapor-valida-v5-bna-proxy"
    # version token v5 stops the app name
    assert arn.detect_app("lambda", "vapor-valida-v5-bna-proxy") == "vapor-valida"


def test_s3_bucket_no_type():
    p = arn.parse_arn("arn:aws:s3:::snet-facetec-santander-consumer-qa")
    assert p["service"] == "s3"
    assert p["region"] == ""
    assert p["resource_type"] == ""
    assert p["resource_name"] == "snet-facetec-santander-consumer-qa"
    # strips trailing env (qa) -> everything before it
    assert arn.detect_app("s3", "snet-facetec-santander-consumer-qa") == "snet-facetec-santander-consumer"


def test_rds_db():
    p = arn.parse_arn("arn:aws:rds:us-east-1:056029200009:db:valida-v5-production-galicia")
    assert p["resource_type"] == "db"
    assert p["resource_name"] == "valida-v5-production-galicia"
    assert arn.detect_app("rds", "valida-v5-production-galicia") == "valida"


def test_cloudfront_distribution_opaque():
    p = arn.parse_arn("arn:aws:cloudfront::882448583764:distribution/E1BGOPYB9WVD2Y")
    assert p["service"] == "cloudfront"
    assert p["resource_type"] == "distribution"
    assert arn.detect_app("cloudfront", "E1BGOPYB9WVD2Y") is None


def test_elasticache():
    p = arn.parse_arn("arn:aws:elasticache:us-east-1:056029200009:replicationgroup:cache-valida")
    assert p["resource_type"] == "replicationgroup"
    assert p["resource_name"] == "cache-valida"


def test_cloudwatch_alarm():
    p = arn.parse_arn("arn:aws:cloudwatch:us-east-1:056029200009:alarm:Bloqueos_WAF")
    assert p["resource_type"] == "alarm"
    assert p["resource_name"] == "Bloqueos_WAF"


def test_securityhub_account_pseudo_arn():
    p = arn.parse_arn("AWS::::Account:019419901195")
    assert p["service"] == "account"
    assert p["resource_name"] == "019419901195"


def test_detect_environment_from_account():
    assert arn.detect_environment("SOCIALNET VALIDA PROD") == "PROD"
    assert arn.detect_environment("Servicios Staging") == "Staging"
    assert arn.detect_environment("New Servicios QA") == "QA"
    assert arn.detect_environment("SOCIALNET VALIDA DEV") == "DEV"
    assert arn.detect_environment("New Servicios Production") == "PROD"
    assert arn.detect_environment("Security Logs") == "UNKNOWN"


def test_detect_environment_devops_not_dev():
    # 'devops' must not be read as the DEV environment.
    assert arn.detect_environment("Security", "facetec-v10-devops-artifacts") == "UNKNOWN"


def test_extract_cve():
    assert arn.extract_cve("CVE-2026-118669 - python3-oauthlib") == "CVE-2026-118669"
    assert arn.extract_cve("EC2 instances should use IMDSv2") is None
