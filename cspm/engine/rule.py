from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import uuid
from pydantic import BaseModel, ConfigDict

from cspm.engine.evaluator import evaluate_condition
from cspm.models import Finding, Resource, Scan
from cspm.scoring.posture import calculate_posture_score
from cspm.scoring.risk import calculate_finding_risk_score


RESOURCE_TYPE_LABELS: dict[str, str] = {
    "s3_bucket": "S3 bucket",
    "security_group": "Security group",
    "iam_user": "IAM user",
    "iam_role": "IAM role",
    "rds_instance": "RDS instance",
    "cloudtrail_trail": "CloudTrail trail",
    "aws_account": "AWS account",
    "ec2_instance": "EC2 instance",
    "vpc": "VPC",
    "azure_storage": "Storage account",
    "azure_nsg": "Network security group",
    "azure_role_assignment": "Role assignment",
    "azure_subscription": "Azure subscription",
}

SEVERITY_DOWN: dict[str, str] = {
    "CRITICAL": "HIGH",
    "HIGH": "MEDIUM",
    "MEDIUM": "LOW",
    "LOW": "LOW",
}


def format_resource_type(raw_type: str) -> str:
    return RESOURCE_TYPE_LABELS.get(raw_type, raw_type.replace("_", " ").title())


def format_resource_name(resource: Resource) -> str:
    if resource.type == "security_group":
        sg_id = resource.id.split("/")[-1] if "/" in resource.id else resource.name
        if resource.name and resource.name != sg_id:
            return f"{resource.name} ({sg_id})"
        return sg_id
    if resource.type == "cloudtrail_trail" and "/" in resource.id:
        return resource.id.split("/")[-1]
    return resource.name or resource.id


class Rule(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    title: str
    category: str
    severity: str
    cis_id: str
    resource_type: str
    condition: str | dict[str, Any]
    remediation_text: str
    aws_cli_fix: str = ""
    terraform_fix: str = ""
    azure_cli_fix: str = ""
    plain_title: str = ""
    what_is_wrong: str = ""
    why_it_matters: str = ""
    fix_steps: list[str] | str = ""


class RuleEngine:
    """Evaluates rules against normalized resources to generate security findings."""

    def __init__(self, rules: list[Rule] | None = None) -> None:
        self.rules: list[Rule] = rules if rules is not None else []

    @classmethod
    def from_directory(cls, directory: str | Path) -> "RuleEngine":
        from cspm.engine.loader import load_rules

        rules = load_rules(directory)
        return cls(rules=rules)

    def evaluate_resource(self, resource: Resource) -> list[Finding]:
        findings: list[Finding] = []
        for rule in self.rules:
            if rule.resource_type != resource.type:
                continue
            try:
                is_violation = evaluate_condition(rule.condition, resource)
            except Exception:
                continue
            if is_violation:
                finding = Finding(
                    rule_id=rule.id,
                    resource_id=resource.id,
                    severity=rule.severity,
                    cis_id=rule.cis_id,
                    title=rule.title,
                    remediation=rule.remediation_text,
                    status="FAIL",
                    category=rule.category,
                    provider=resource.provider,
                    aws_cli_fix=rule.aws_cli_fix,
                    azure_cli_fix=getattr(rule, "azure_cli_fix", ""),
                    terraform_fix=rule.terraform_fix,
                    resource_type=format_resource_type(resource.type),
                    resource_name=format_resource_name(resource),
                    region=resource.region,
                    plain_title=getattr(rule, "plain_title", "") or rule.title,
                    what_is_wrong=getattr(rule, "what_is_wrong", ""),
                    why_it_matters=getattr(rule, "why_it_matters", ""),
                    fix_steps=getattr(rule, "fix_steps", ""),
                )
                if resource.type == "security_group" and resource.config.get("is_attached") is False:
                    finding.severity = SEVERITY_DOWN.get(finding.severity.upper(), finding.severity)
                    context_msg = "not attached to any resource right now"
                    if context_msg not in finding.what_is_wrong:
                        finding.what_is_wrong = f"{finding.what_is_wrong.rstrip('.')} ({context_msg})."
                    if context_msg not in finding.title:
                        finding.title = f"{finding.title} ({context_msg})"

                calculate_finding_risk_score(finding, resource)
                findings.append(finding)
        return findings

    def evaluate(self, resources: list[Resource]) -> list[Finding]:
        # Identify referenced security groups across resources
        referenced_sgs: set[str] = set()
        for r in resources:
            if r.type in {"ec2_instance", "rds_instance"}:
                for sg_ref in r.config.get("security_groups", []):
                    referenced_sgs.add(sg_ref)
                    if "/" in sg_ref:
                        referenced_sgs.add(sg_ref.split("/")[-1])

        findings: list[Finding] = []
        for resource in resources:
            if resource.type == "security_group" and "is_attached" not in resource.config:
                sg_id = resource.id.split("/")[-1] if "/" in resource.id else resource.id
                if sg_id not in referenced_sgs and resource.id not in referenced_sgs and resource.name not in referenced_sgs:
                    # In fixture mode or unreferenced security group
                    pass

            findings.extend(self.evaluate_resource(resource))
        return findings

    def scan(
        self,
        resources: list[Resource],
        scan_id: str | None = None,
    ) -> tuple[Scan, list[Finding]]:
        findings = self.evaluate(resources)
        posture_res = calculate_posture_score(findings, resources=resources, rules=self.rules)
        scan = Scan(
            id=scan_id or str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            score=posture_res.score,
            passed_checks=posture_res.passed_checks,
            total_checks=posture_res.total_checks,
        )
        return scan, findings
