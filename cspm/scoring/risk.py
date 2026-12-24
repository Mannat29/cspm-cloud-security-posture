from typing import Any
from cspm.models import Finding, Resource

SEVERITY_WEIGHTS: dict[str, float] = {
    "CRITICAL": 10.0,
    "HIGH": 6.0,
    "MEDIUM": 3.0,
    "LOW": 1.0,
}


def calculate_severity_weight(severity: str) -> float:
    return SEVERITY_WEIGHTS.get(severity.upper().strip(), 1.0)


def derive_internet_exposure(
    resource: Resource | None = None,
    finding: Finding | None = None,
) -> float:
    if resource is None:
        return 1.0

    tags: dict[str, str] = {str(k).lower(): str(v).lower() for k, v in resource.tags.items()}
    config: dict[str, Any] = resource.config or {}

    # Explicit override in config or tags
    if "internet_exposure" in config:
        try:
            return float(config["internet_exposure"])
        except (ValueError, TypeError):
            pass
    if "internet_exposure" in tags:
        try:
            return float(tags["internet_exposure"])
        except (ValueError, TypeError):
            pass

    # Check for explicit private tag
    is_private_tagged = any(
        tags.get(k) in {"private", "internal", "isolated"}
        for k in ("exposure", "network", "visibility", "tier", "access")
    )

    factors: list[float] = []

    # Config inspections
    if config.get("publicly_accessible") is True:
        factors.append(2.0)
    if config.get("acl_allows_public") is True:
        factors.append(2.0)
    if config.get("public_policy_allows_wildcard") is True:
        factors.append(2.0)
    if config.get("public_access_block_enabled") is False:
        factors.append(1.5)
    if config.get("has_public_ip") is True or bool(config.get("public_ip")):
        factors.append(2.0)
    if config.get("trust_wildcard_principal") is True:
        factors.append(1.8)

    if config.get("allow_blob_public_access") is True:
        factors.append(2.0)

    ingress_rules = config.get("ingress_rules")
    if isinstance(ingress_rules, list):
        for rule in ingress_rules:
            if isinstance(rule, dict) and rule.get("cidr") in {"0.0.0.0/0", "::/0"}:
                factors.append(2.0)
                break

    security_rules = config.get("security_rules")
    if isinstance(security_rules, list):
        for rule in security_rules:
            if isinstance(rule, dict) and rule.get("access") == "Allow":
                if rule.get("source_address_prefix") in {"*", "0.0.0.0/0", "Internet", "::/0"}:
                    factors.append(2.0)
                    break

    # Tags inspections
    if any(
        tags.get(k) in {"public", "internet", "external", "dmz"}
        for k in ("exposure", "network", "visibility", "access", "type")
    ):
        factors.append(2.0)
    if tags.get("internet_facing") in {"true", "yes", "1"}:
        factors.append(2.0)
    if tags.get("role") in {"web", "public", "dmz", "api", "load-balancer"}:
        factors.append(1.5)

    if factors:
        return max(factors)
    if is_private_tagged:
        return 0.5
    return 1.0


def derive_data_sensitivity(
    resource: Resource | None = None,
    finding: Finding | None = None,
) -> float:
    if resource is None:
        return 1.0

    tags: dict[str, str] = {str(k).lower(): str(v).lower() for k, v in resource.tags.items()}
    config: dict[str, Any] = resource.config or {}

    # Explicit override in config or tags
    if "data_sensitivity" in config:
        try:
            return float(config["data_sensitivity"])
        except (ValueError, TypeError):
            pass
    if "data_sensitivity" in tags:
        try:
            return float(tags["data_sensitivity"])
        except (ValueError, TypeError):
            pass

    factors: list[float] = []

    # Tag classification
    for key in ("dataclassification", "data-classification", "classification", "datasensitivity", "sensitivity", "confidentiality"):
        val = tags.get(key, "")
        if val in {"restricted", "top-secret", "critical"}:
            factors.append(2.0)
        elif val in {"confidential", "pii", "phi", "pci", "secret", "high", "sensitive"}:
            factors.append(1.75)
        elif val in {"internal", "medium"}:
            factors.append(1.25)
        elif val in {"public", "low"}:
            factors.append(1.0)

    # Environment
    env = tags.get("environment", "") or tags.get("env", "")
    if env in {"production", "prod"}:
        factors.append(1.5)
    elif env in {"staging", "stage", "uat"}:
        factors.append(1.25)
    elif env in {"analytics"}:
        factors.append(1.2)
    elif env in {"development", "dev", "test"}:
        factors.append(1.0)

    # Department
    dept = tags.get("department", "") or tags.get("team", "")
    if dept in {"finance", "payments", "security", "hr"}:
        factors.append(1.5)
    elif dept in {"engineering"}:
        factors.append(1.2)
    elif dept in {"marketing"}:
        factors.append(1.1)

    # Resource type sensitivity
    if resource.type == "rds_instance":
        factors.append(1.3)
    elif resource.type in {"iam_user", "iam_role"}:
        factors.append(1.2)
    elif resource.type == "cloudtrail_trail":
        factors.append(1.1)

    return max(factors, default=1.0)


def calculate_finding_risk_score(
    finding: Finding,
    resource: Resource | None = None,
) -> float:
    severity_weight = calculate_severity_weight(finding.severity)
    internet_exposure = derive_internet_exposure(resource, finding)
    data_sensitivity = derive_data_sensitivity(resource, finding)
    risk_score = round(severity_weight * internet_exposure * data_sensitivity, 2)
    finding.risk_score = risk_score
    return risk_score


calculate_risk_score = calculate_finding_risk_score
