from pathlib import Path
import pytest

from cspm.collectors.aws import AWSCollector
from cspm.engine import Rule, RuleEngine, evaluate_condition, load_rule, load_rules
from cspm.models import Finding, Resource


ROOT_DIR = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT_DIR / "rules" / "aws"
FIXTURES_DIR = ROOT_DIR / "fixtures"


def test_load_rules_and_fields() -> None:
    rules = load_rules(RULES_DIR)
    assert len(rules) >= 15

    expected_categories = {
        "exposed resources",
        "excessive IAM",
        "insecure network",
        "weak controls",
    }
    categories_found = {r.category for r in rules}
    assert expected_categories.issubset(categories_found)

    for rule in rules:
        assert rule.id
        assert rule.title
        assert rule.category in expected_categories
        assert rule.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        assert rule.cis_id
        assert rule.resource_type in {
            "s3_bucket",
            "iam_user",
            "iam_role",
            "security_group",
            "rds_instance",
            "cloudtrail_trail",
            "aws_account",
            "ec2_instance",
            "vpc",
        }
        assert rule.condition
        assert rule.remediation_text
        assert rule.aws_cli_fix
        assert rule.terraform_fix


def test_aws_collector_fixture_mode() -> None:
    collector_insecure = AWSCollector(FIXTURES_DIR / "aws_insecure.json")
    insecure_resources = collector_insecure.collect()
    assert len(insecure_resources) >= 10
    assert all(isinstance(r, Resource) for r in insecure_resources)

    collector_secure = AWSCollector(FIXTURES_DIR / "aws_secure.json")
    secure_resources = collector_secure.collect()
    assert len(secure_resources) >= 5
    assert all(isinstance(r, Resource) for r in secure_resources)


def test_evaluate_secure_fixture_has_zero_findings() -> None:
    engine = RuleEngine.from_directory(RULES_DIR)
    collector = AWSCollector(FIXTURES_DIR / "aws_secure.json")
    resources = collector.collect()

    findings = engine.evaluate(resources)
    assert len(findings) == 0


def test_evaluate_insecure_fixture_finds_planted_problems() -> None:
    engine = RuleEngine.from_directory(RULES_DIR)
    collector = AWSCollector(FIXTURES_DIR / "aws_insecure.json")
    resources = collector.collect()

    findings = engine.evaluate(resources)

    # Insecure fixture has about 20 planted problems
    assert 18 <= len(findings) <= 26

    # Verify all findings are FAIL and have required attributes
    for finding in findings:
        assert isinstance(finding, Finding)
        assert finding.status == "FAIL"
        assert finding.rule_id
        assert finding.resource_id
        assert finding.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        assert finding.cis_id
        assert finding.title
        assert finding.remediation

    # Verify findings cover all 4 categories
    rule_map = {r.id: r for r in engine.rules}
    categories = {rule_map[f.rule_id].category for f in findings if f.rule_id in rule_map}
    assert categories == {
        "exposed resources",
        "excessive IAM",
        "insecure network",
        "weak controls",
    }

    # Verify findings cover all targeted resource types
    res_map = {r.id: r for r in resources}
    resource_types = {res_map[f.resource_id].type for f in findings if f.resource_id in res_map}
    assert resource_types == {
        "s3_bucket",
        "iam_user",
        "iam_role",
        "security_group",
        "rds_instance",
        "cloudtrail_trail",
    }


def test_condition_evaluator_dict_format() -> None:
    res = Resource(
        id="arn:aws:rds:us-east-1:123:db:test",
        provider="aws",
        type="rds_instance",
        name="test",
        region="us-east-1",
        config={"storage_encrypted": False},
        tags={},
    )
    assert evaluate_condition({"field": "config.storage_encrypted", "operator": "eq", "value": False}, res) is True
    assert evaluate_condition({"field": "config.storage_encrypted", "operator": "eq", "value": True}, res) is False
