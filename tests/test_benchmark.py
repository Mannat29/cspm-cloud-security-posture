from pathlib import Path
import pytest

from cspm.models import Finding
from scripts.benchmark_prowler import (
    ProwlerFinding,
    compare_findings,
    is_match,
    normalize_resource_id,
    parse_prowler_findings,
    run_benchmark,
)

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def test_normalize_resource_id() -> None:
    assert normalize_resource_id("arn:aws:s3:::my-bucket") == "my-bucket"
    assert normalize_resource_id("arn:aws:iam::123456789012:role/my-role") == "my-role"
    assert normalize_resource_id("sg-0123456789") == "sg-0123456789"


def test_parse_prowler_findings() -> None:
    prowler_file = FIXTURES_DIR / "prowler_sample.json"
    findings = parse_prowler_findings(prowler_file)
    assert len(findings) > 0
    assert any(f.check_id == "s3_bucket_default_encryption" for f in findings)


def test_is_match() -> None:
    cspm_f = Finding(
        rule_id="s3-encryption-disabled",
        resource_id="arn:aws:s3:::test-bucket",
        severity="MEDIUM",
        cis_id="2.1.3",
        title="Test",
        remediation="Test",
        status="FAIL",
    )
    prowler_f = ProwlerFinding(
        check_id="s3_bucket_default_encryption",
        resource_id="arn:aws:s3:::test-bucket",
        status="FAIL",
        cis_ids={"2.1.3"},
    )
    assert is_match(cspm_f, prowler_f)


def test_run_benchmark_counts() -> None:
    result = run_benchmark()
    assert result.detected >= 0
    assert result.missed >= 0
    assert result.extra >= 0
    assert result.detected + result.missed > 0
