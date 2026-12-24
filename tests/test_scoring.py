from datetime import datetime, timezone
from pathlib import Path
import pytest

from cspm.collectors.aws import AWSCollector
from cspm.db.service import get_findings, get_scans, save_scan
from cspm.engine import RuleEngine
from cspm.models import Finding, Resource, Scan
from cspm.scoring import (
    DriftReport,
    FindingChange,
    RescanResult,
    calculate_finding_risk_score,
    calculate_posture_score,
    calculate_risk_score,
    calculate_severity_weight,
    derive_data_sensitivity,
    derive_internet_exposure,
    detect_drift,
    rescan,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT_DIR / "rules" / "aws"
FIXTURES_DIR = ROOT_DIR / "fixtures"


def test_severity_weights() -> None:
    assert calculate_severity_weight("CRITICAL") == 10.0
    assert calculate_severity_weight("critical") == 10.0
    assert calculate_severity_weight("HIGH") == 6.0
    assert calculate_severity_weight("MEDIUM") == 3.0
    assert calculate_severity_weight("LOW") == 1.0
    assert calculate_severity_weight("UNKNOWN") == 1.0


def test_two_criticals_plus_four_highs_clearly_below_70() -> None:
    findings = [
        Finding(
            rule_id=f"crit-{i}",
            resource_id=f"res-crit-{i}",
            severity="CRITICAL",
            cis_id="1.1",
            title=f"Crit {i}",
            remediation="Fix",
            status="FAIL",
        )
        for i in range(2)
    ] + [
        Finding(
            rule_id=f"high-{i}",
            resource_id=f"res-high-{i}",
            severity="HIGH",
            cis_id="2.1",
            title=f"High {i}",
            remediation="Fix",
            status="FAIL",
        )
        for i in range(4)
    ]
    res = calculate_posture_score(findings)
    assert res.score < 70.0
    assert res < 70.0
    for total_c in [10, 15, 20]:
        r = calculate_posture_score(findings, total_checks=total_c)
        assert r.score < 70.0
        assert r.passed_checks == total_c - 6
        assert r.total_checks == total_c


def test_internet_exposure_derivation() -> None:
    # Publicly accessible RDS
    res_rds = Resource(
        id="db-1",
        provider="aws",
        type="rds_instance",
        name="db-prod",
        region="us-east-1",
        config={"publicly_accessible": True},
        tags={},
    )
    assert derive_internet_exposure(res_rds) == 2.0

    # Open security group ingress
    res_sg = Resource(
        id="sg-1",
        provider="aws",
        type="security_group",
        name="web-sg",
        region="us-east-1",
        config={"ingress_rules": [{"cidr": "0.0.0.0/0", "port": 22}]},
        tags={},
    )
    assert derive_internet_exposure(res_sg) == 2.0

    # Web role tag
    res_web = Resource(
        id="sg-2",
        provider="aws",
        type="security_group",
        name="sg-web",
        region="us-east-1",
        config={},
        tags={"Role": "web"},
    )
    assert derive_internet_exposure(res_web) == 1.5

    # Explicit private tag
    res_priv = Resource(
        id="s3-1",
        provider="aws",
        type="s3_bucket",
        name="internal-bucket",
        region="us-east-1",
        config={"public_access_block_enabled": True},
        tags={"Exposure": "private"},
    )
    assert derive_internet_exposure(res_priv) == 0.5


def test_data_sensitivity_derivation() -> None:
    # Restricted / confidential tags
    res_restricted = Resource(
        id="s3-conf",
        provider="aws",
        type="s3_bucket",
        name="pii-data",
        region="us-east-1",
        config={},
        tags={"DataClassification": "restricted"},
    )
    assert derive_data_sensitivity(res_restricted) == 2.0

    # Production environment
    res_prod = Resource(
        id="s3-prod",
        provider="aws",
        type="s3_bucket",
        name="prod-data",
        region="us-east-1",
        config={},
        tags={"Environment": "production"},
    )
    assert derive_data_sensitivity(res_prod) == 1.5

    # Department
    res_finance = Resource(
        id="iam-1",
        provider="aws",
        type="iam_user",
        name="cfo",
        region="global",
        config={},
        tags={"Department": "finance"},
    )
    assert derive_data_sensitivity(res_finance) == 1.5


def test_finding_risk_score_calculation() -> None:
    res = Resource(
        id="arn:aws:rds:us-east-1:123:db:test",
        provider="aws",
        type="rds_instance",
        name="test",
        region="us-east-1",
        config={"publicly_accessible": True},
        tags={"Environment": "production"},
    )
    finding = Finding(
        rule_id="rds_publicly_accessible",
        resource_id=res.id,
        severity="CRITICAL",
        cis_id="2.3",
        title="RDS Public",
        remediation="Make private",
        status="FAIL",
    )
    score = calculate_finding_risk_score(finding, res)
    # severity (10.0) x internet_exposure (2.0) x data_sensitivity (1.5) = 30.0
    assert score == 30.0
    assert finding.risk_score == 30.0


def test_posture_score_bounds_and_values() -> None:
    # 0 findings gives 100.0%
    assert calculate_posture_score([]) == 100.0

    # Checks passed vs total
    findings = [
        Finding(
            rule_id="r1",
            resource_id="res1",
            severity="HIGH",
            cis_id="1.1",
            title="T",
            remediation="R",
            status="FAIL",
        )
    ]
    # 1 fail out of 10 checks = 90.0%
    score = calculate_posture_score(findings, total_checks=10)
    assert score == 90.0

    # Clamping between 0 and 100
    assert 0.0 <= calculate_posture_score(findings) <= 100.0


def test_rescan_marks_fixed_and_still_open() -> None:
    f1 = Finding(
        rule_id="rule-s3-enc",
        resource_id="arn:aws:s3:::bucket-a",
        severity="HIGH",
        cis_id="1.1",
        title="S3 unencrypted",
        remediation="Enable encryption",
        status="FAIL",
    )
    f2 = Finding(
        rule_id="rule-rds-pub",
        resource_id="arn:aws:rds:us-east-1:123:db:db-b",
        severity="CRITICAL",
        cis_id="2.1",
        title="RDS public",
        remediation="Disable public access",
        status="FAIL",
    )
    previous_findings = [f1, f2]

    # Rescan finds only f1 still violating, f2 is gone (fixed), f3 is newly found
    f3 = Finding(
        rule_id="rule-iam-mfa",
        resource_id="arn:aws:iam::123:user/bob",
        severity="MEDIUM",
        cis_id="3.1",
        title="MFA disabled",
        remediation="Enable MFA",
        status="FAIL",
    )
    current_findings = [f1.model_copy(), f3]

    result = rescan(
        current_findings=current_findings,
        previous_findings=previous_findings,
    )

    assert isinstance(result, RescanResult)
    assert isinstance(result, list)

    # f2 should be marked FIXED
    fixed_ids = [(f.rule_id, f.resource_id) for f in result.fixed]
    assert (f2.rule_id, f2.resource_id) in fixed_ids
    fixed_finding = next(f for f in result if f.rule_id == f2.rule_id)
    assert fixed_finding.status == "FIXED"
    assert fixed_finding.risk_score == 0.0

    # f1 should be marked STILL_OPEN
    still_open_ids = [(f.rule_id, f.resource_id) for f in result.still_open]
    assert (f1.rule_id, f1.resource_id) in still_open_ids
    still_open_finding = next(f for f in result if f.rule_id == f1.rule_id)
    assert still_open_finding.status == "STILL_OPEN"

    # f3 should be marked OPEN
    new_ids = [(f.rule_id, f.resource_id) for f in result.new]
    assert (f3.rule_id, f3.resource_id) in new_ids


def test_drift_detection_new_resolved_changed(tmp_path: Path) -> None:
    db_file = tmp_path / "drift.db"
    t1 = datetime(2026, 11, 1, 10, 0, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 11, 1, 11, 0, 0, tzinfo=timezone.utc)

    f_common = Finding(
        rule_id="r_common",
        resource_id="res_common",
        severity="MEDIUM",
        cis_id="1.0",
        title="Old Title",
        remediation="Fix it",
        status="FAIL",
        risk_score=4.0,
        timestamp=t1,
    )
    f_resolved = Finding(
        rule_id="r_resolved",
        resource_id="res_resolved",
        severity="HIGH",
        cis_id="2.0",
        title="To be fixed",
        remediation="Remediate",
        status="FAIL",
        risk_score=7.0,
        timestamp=t1,
    )

    save_scan(
        scan_id="scan-prev",
        timestamp=t1,
        score=70.0,
        resources=[],
        findings=[f_common, f_resolved],
        db_path=db_file,
    )

    f_common_changed = Finding(
        rule_id="r_common",
        resource_id="res_common",
        severity="CRITICAL",  # Changed severity!
        cis_id="1.0",
        title="Old Title",
        remediation="Fix it",
        status="FAIL",
        risk_score=20.0,  # Changed risk_score!
        timestamp=t2,
    )
    f_new = Finding(
        rule_id="r_new",
        resource_id="res_new",
        severity="LOW",
        cis_id="3.0",
        title="Newly detected issue",
        remediation="Fix new",
        status="FAIL",
        risk_score=1.0,
        timestamp=t2,
    )

    save_scan(
        scan_id="scan-curr",
        timestamp=t2,
        score=85.0,
        resources=[],
        findings=[f_common_changed, f_new],
        db_path=db_file,
    )

    drift: DriftReport = detect_drift("scan-prev", "scan-curr", db_path=db_file)

    # Check timestamps
    assert drift.baseline_timestamp == t1
    assert drift.current_timestamp == t2
    assert drift.timestamp is not None

    # Check new
    assert len(drift.new) == 1
    assert drift.new[0].rule_id == "r_new"
    assert drift["new"][0].rule_id == "r_new"

    # Check resolved
    assert len(drift.resolved) == 1
    assert drift.resolved[0].rule_id == "r_resolved"
    assert drift.resolved[0].status == "FIXED"

    # Check changed
    assert len(drift.changed) == 1
    change = drift.changed[0]
    assert isinstance(change, FindingChange)
    assert change.rule_id == "r_common"
    assert "severity" in change.field_changes
    assert change.field_changes["severity"]["old"] == "MEDIUM"
    assert change.field_changes["severity"]["new"] == "CRITICAL"
    assert change.timestamp == t2


def test_engine_scan_insecure_then_secure_score_rises() -> None:
    engine = RuleEngine.from_directory(RULES_DIR)
    insecure_resources = AWSCollector(FIXTURES_DIR / "aws_insecure.json").collect()
    secure_resources = AWSCollector(FIXTURES_DIR / "aws_secure.json").collect()

    scan_insecure, findings_insecure = engine.scan(insecure_resources)
    scan_secure, findings_secure = engine.scan(secure_resources)

    # Confirm insecure scan has violations and risk scores assigned
    assert len(findings_insecure) > 0
    assert all(f.risk_score > 0.0 for f in findings_insecure)

    # Confirm secure scan has zero violations and 100% score
    assert len(findings_secure) == 0
    assert scan_secure.score == 100.0

    # Confirm score rises
    assert scan_secure.score > scan_insecure.score
    assert scan_insecure.score <= 70.0

    # Rescan secure resources against previous insecure findings
    rescan_result = rescan(
        current_resources=secure_resources,
        previous_findings=findings_insecure,
        rules=engine.rules,
    )
    assert len(rescan_result.fixed) == len(findings_insecure)
    assert len(rescan_result.still_open) == 0
    assert rescan_result.score == 100.0

    # Drift between insecure scan and secure scan
    drift = detect_drift(findings_insecure, findings_secure)
    assert len(drift.resolved) == len(findings_insecure)
    assert len(drift.new) == 0
