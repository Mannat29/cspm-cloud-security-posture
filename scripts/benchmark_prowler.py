#!/usr/bin/env python3
"""Benchmark script comparing CSPM findings against Prowler JSON output."""

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Ensure repository root is on sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cspm.collectors.aws import AWSCollector
from cspm.engine.loader import load_rules
from cspm.engine.rule import RuleEngine
from cspm.models import Finding, Resource

# Default paths
DEFAULT_PROWLER_PATH = REPO_ROOT / "fixtures" / "prowler_sample.json"
DEFAULT_FIXTURE_PATH = REPO_ROOT / "fixtures" / "aws_insecure.json"
DEFAULT_RULES_PATH = REPO_ROOT / "rules" / "aws"

PROWLER_CHECK_MAP: dict[str, set[str]] = {
    "s3-encryption-disabled": {
        "s3_bucket_default_encryption",
        "s3_bucket_server_side_encryption",
    },
    "s3-bucket-public-access-block": {
        "s3_bucket_public_access_block",
        "s3_bucket_level_public_access_block",
    },
    "s3-bucket-public-policy": {
        "s3_bucket_policy_public_write_access",
        "s3_bucket_policy_public_read_access",
    },
    "s3-bucket-public-read-acl": {
        "s3_bucket_acl_prohibited",
        "s3_bucket_public_read_acl",
    },
    "sg-ssh-open-to-world": {
        "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22",
    },
    "sg-rdp-open-to-world": {
        "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_3389",
    },
    "sg-all-ports-open-to-world": {
        "ec2_securitygroup_allow_ingress_from_internet_to_all_ports",
    },
    "sg-db-open-to-world": {
        "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_database",
        "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_3306",
        "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_5432",
    },
    "iam-root-access-key": {
        "iam_root_access_key",
    },
    "iam-user-mfa-disabled": {
        "iam_user_mfa_enabled_console_access",
        "iam_root_mfa_enabled",
    },
    "iam-user-admin-policy": {
        "iam_user_administrator_access_policy",
    },
    "iam-role-wildcard-principal": {
        "iam_role_cross_account_wildcard",
        "iam_role_administrator_access_policy",
    },
    "rds-publicly-accessible": {
        "rds_instance_no_publicly_accessible",
    },
    "rds-storage-unencrypted": {
        "rds_instance_storage_encryption_enabled",
    },
    "cloudtrail-multi-region-disabled": {
        "cloudtrail_multi_region_enabled",
    },
    "cloudtrail-log-validation-disabled": {
        "cloudtrail_log_file_validation_enabled",
    },
}


@dataclass
class ProwlerFinding:
    check_id: str
    resource_id: str
    status: str
    cis_ids: set[str]


@dataclass
class BenchmarkResult:
    detected: int
    missed: int
    extra: int
    detected_items: list[tuple[str, str]]
    missed_items: list[tuple[str, str]]
    extra_items: list[tuple[str, str]]


def normalize_resource_id(raw_id: str) -> str:
    """Normalize ARN or resource ID for comparison."""
    val = raw_id.strip()
    if val.startswith("arn:aws:"):
        parts = val.split(":")
        if len(parts) >= 6:
            # Handles arn:aws:s3:::bucket or arn:aws:service:region:acct:res_type/res_name
            tail = parts[-1]
            if "/" in tail:
                return tail.split("/")[-1]
            return tail
    return val


def parse_prowler_findings(prowler_path: Path) -> list[ProwlerFinding]:
    """Parse findings from Prowler JSON file or JSONL."""
    if not prowler_path.exists():
        raise FileNotFoundError(f"Prowler output file not found: {prowler_path}")

    raw_text = prowler_path.read_text(encoding="utf-8").strip()
    items: list[dict[str, Any]] = []

    if raw_text.startswith("["):
        loaded = json.loads(raw_text)
        if isinstance(loaded, list):
            items = loaded
    else:
        for line in raw_text.splitlines():
            line = line.strip()
            if line:
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    parsed: list[ProwlerFinding] = []
    for item in items:
        status = str(item.get("Status") or item.get("status") or "").upper()
        if status and status not in ("FAIL", "FAILED"):
            continue

        check_id = str(item.get("CheckID") or item.get("check_id") or item.get("Check") or "")
        res_id = str(
            item.get("ResourceId")
            or item.get("resource_id")
            or item.get("ResourceArn")
            or item.get("resource_arn")
            or item.get("ResourceName")
            or ""
        )

        cis_ids: set[str] = set()
        compliance = item.get("Compliance") or item.get("compliance") or {}
        if isinstance(compliance, dict):
            for k, v in compliance.items():
                if "CIS" in k.upper():
                    if isinstance(v, list):
                        cis_ids.update(str(x) for x in v)
                    elif isinstance(v, str):
                        cis_ids.add(v)

        parsed.append(
            ProwlerFinding(
                check_id=check_id,
                resource_id=res_id,
                status=status or "FAIL",
                cis_ids=cis_ids,
            )
        )
    return parsed


def load_cspm_findings(fixture_path: Path, rules_path: Path) -> list[Finding]:
    """Load and evaluate CSPM findings for given resource fixture and rules."""
    collector = AWSCollector(fixture_path=fixture_path)
    resources: list[Resource] = collector.collect()
    engine = RuleEngine(rules=load_rules(rules_path))
    return engine.evaluate(resources)


def is_match(cspm: Finding, prowler: ProwlerFinding) -> bool:
    """Check whether a CSPM finding corresponds to a Prowler finding."""
    c_res = normalize_resource_id(cspm.resource_id)
    p_res = normalize_resource_id(prowler.resource_id)
    if c_res != p_res and cspm.resource_id != prowler.resource_id:
        return False

    # Check mapping table
    allowed_prowler_checks = PROWLER_CHECK_MAP.get(cspm.rule_id, set())
    if prowler.check_id in allowed_prowler_checks:
        return True

    # Check CIS benchmark ID
    if cspm.cis_id and cspm.cis_id in prowler.cis_ids:
        return True

    # Check normalized string matching
    c_rule_norm = cspm.rule_id.replace("-", "_").lower()
    p_check_norm = prowler.check_id.replace("-", "_").lower()
    return c_rule_norm in p_check_norm or p_check_norm in c_rule_norm


def compare_findings(
    cspm_findings: list[Finding],
    prowler_findings: list[ProwlerFinding],
) -> BenchmarkResult:
    """Compute detected, missed, and extra findings counts."""
    matched_cspm_indices: set[int] = set()
    matched_prowler_indices: set[int] = set()

    for p_idx, p_find in enumerate(prowler_findings):
        for c_idx, c_find in enumerate(cspm_findings):
            if is_match(c_find, p_find):
                matched_prowler_indices.add(p_idx)
                matched_cspm_indices.add(c_idx)

    detected_items = [
        (prowler_findings[i].check_id, prowler_findings[i].resource_id)
        for i in sorted(matched_prowler_indices)
    ]
    missed_items = [
        (prowler_findings[i].check_id, prowler_findings[i].resource_id)
        for i in range(len(prowler_findings))
        if i not in matched_prowler_indices
    ]
    extra_items = [
        (cspm_findings[i].rule_id, cspm_findings[i].resource_id)
        for i in range(len(cspm_findings))
        if i not in matched_cspm_indices
    ]

    return BenchmarkResult(
        detected=len(detected_items),
        missed=len(missed_items),
        extra=len(extra_items),
        detected_items=detected_items,
        missed_items=missed_items,
        extra_items=extra_items,
    )


def run_benchmark(
    prowler_path: Path = DEFAULT_PROWLER_PATH,
    fixture_path: Path = DEFAULT_FIXTURE_PATH,
    rules_path: Path = DEFAULT_RULES_PATH,
) -> BenchmarkResult:
    """Run end-to-end benchmark comparison."""
    prowler_findings = parse_prowler_findings(prowler_path)
    cspm_findings = load_cspm_findings(fixture_path, rules_path)
    return compare_findings(cspm_findings, prowler_findings)


def main() -> None:
    parser = argparse.ArgumentParser(description="CSPM vs Prowler Benchmark Comparator")
    parser.add_argument(
        "--prowler",
        type=Path,
        default=DEFAULT_PROWLER_PATH,
        help="Path to Prowler JSON output file (placeholder path by default)",
    )
    parser.add_argument(
        "--cspm-fixture",
        type=Path,
        default=DEFAULT_FIXTURE_PATH,
        help="Path to CSPM resources JSON fixture",
    )
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=DEFAULT_RULES_PATH,
        help="Path to CSPM YAML rules directory",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON",
    )

    args = parser.parse_args()
    result = run_benchmark(
        prowler_path=args.prowler,
        fixture_path=args.cspm_fixture,
        rules_path=args.rules_dir,
    )

    if args.json:
        print(
            json.dumps(
                {
                    "detected": result.detected,
                    "missed": result.missed,
                    "extra": result.extra,
                },
                indent=2,
            )
        )
    else:
        print("=" * 44)
        print("    CSPM vs Prowler Benchmark Results    ")
        print("=" * 44)
        print(f"Detected: {result.detected}")
        print(f"Missed:   {result.missed}")
        print(f"Extra:    {result.extra}")
        print("=" * 44)


if __name__ == "__main__":
    main()
