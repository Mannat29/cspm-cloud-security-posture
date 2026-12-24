from datetime import datetime, timezone
from pathlib import Path

import pytest

from cspm.models import Finding, Resource, Scan
from cspm.db.service import get_engine, get_findings, get_resources, get_scans, save_scan


def test_resource_and_finding_models() -> None:
    res = Resource(
        id="arn:aws:s3:::my-bucket",
        provider="aws",
        type="s3_bucket",
        name="my-bucket",
        region="us-east-1",
        config={"versioning": False, "public_access_block": False},
        tags={"Environment": "prod"},
    )
    assert res.id == "arn:aws:s3:::my-bucket"
    assert res.provider == "aws"
    assert res.type == "s3_bucket"
    assert res.name == "my-bucket"
    assert res.region == "us-east-1"
    assert res.config["versioning"] is False
    assert res.tags["Environment"] == "prod"

    finding = Finding(
        rule_id="s3_bucket_public_access",
        resource_id=res.id,
        severity="HIGH",
        cis_id="2.1.5",
        title="S3 Bucket Public Access Not Blocked",
        remediation="Enable S3 Public Access Block at bucket level",
        status="FAIL",
    )
    assert finding.rule_id == "s3_bucket_public_access"
    assert finding.resource_id == res.id
    assert finding.severity == "HIGH"
    assert finding.cis_id == "2.1.5"
    assert finding.title == "S3 Bucket Public Access Not Blocked"
    assert finding.remediation == "Enable S3 Public Access Block at bucket level"
    assert finding.status == "FAIL"


def test_save_and_get_scans(tmp_path: Path) -> None:
    db_file = tmp_path / "test_scans.db"
    fixed_time = datetime(2026, 11, 1, 10, 0, 0, tzinfo=timezone.utc)

    scan_id = "scan-001"
    res = Resource(
        id="i-0123456789abcdef0",
        provider="aws",
        type="ec2_instance",
        name="web-server",
        region="us-west-2",
        config={"instance_type": "t3.micro"},
        tags={"Role": "web"},
    )
    finding = Finding(
        rule_id="ec2_instance_no_public_ip",
        resource_id=res.id,
        severity="MEDIUM",
        cis_id="1.2.3",
        title="EC2 Instance Has Public IP",
        remediation="Remove public IPv4 address",
        status="FAIL",
    )

    saved_id = save_scan(
        scan_id=scan_id,
        timestamp=fixed_time,
        score=85.5,
        resources=[res],
        findings=[finding],
        db_path=db_file,
    )
    assert saved_id == scan_id

    scans = get_scans(db_path=db_file)
    assert len(scans) == 1
    assert isinstance(scans[0], Scan)
    assert scans[0].id == "scan-001"
    assert scans[0].score == 85.5
    assert scans[0].timestamp == fixed_time

    resources = get_resources(scan_id=scan_id, db_path=db_file)
    assert len(resources) == 1
    assert resources[0].id == res.id
    assert resources[0].name == "web-server"


def test_get_findings_by_scan_id(tmp_path: Path) -> None:
    db_file = tmp_path / "test_findings.db"

    scan1_id = "scan-aws-01"
    scan2_id = "scan-azure-01"

    f1 = Finding(
        rule_id="iam_root_mfa",
        resource_id="aws-root",
        severity="CRITICAL",
        cis_id="1.1",
        title="Root account MFA not enabled",
        remediation="Enable virtual MFA device for root account",
        status="FAIL",
    )
    f2 = Finding(
        rule_id="storage_https_only",
        resource_id="azure-storage-account-1",
        severity="HIGH",
        cis_id="3.1",
        title="Secure transfer required is disabled",
        remediation="Set supportsHttpsTrafficOnly to true",
        status="FAIL",
    )

    save_scan(scan_id=scan1_id, score=90.0, resources=[], findings=[f1], db_path=db_file)
    save_scan(scan_id=scan2_id, score=70.0, resources=[], findings=[f2], db_path=db_file)

    findings1 = get_findings(scan_id=scan1_id, db_path=db_file)
    assert len(findings1) == 1
    assert findings1[0].rule_id == "iam_root_mfa"
    assert findings1[0].resource_id == "aws-root"
    assert findings1[0].severity == "CRITICAL"
    assert findings1[0].status == "FAIL"

    findings2 = get_findings(scan_id=scan2_id, db_path=db_file)
    assert len(findings2) == 1
    assert findings2[0].rule_id == "storage_https_only"
    assert findings2[0].resource_id == "azure-storage-account-1"
    assert findings2[0].severity == "HIGH"
    assert findings2[0].status == "FAIL"

    # Non-existent scan returns empty list
    assert get_findings(scan_id="non-existent", db_path=db_file) == []
