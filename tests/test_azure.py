from pathlib import Path
from typing import Any
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import Engine

from cspm.api.app import create_app
from cspm.collectors import (
    AzureCollector,
    AzureNSGCollector,
    AzureRoleAssignmentCollector,
    AzureStorageCollector,
)
from cspm.db.service import get_engine, init_db
from cspm.engine import RuleEngine, load_rules
from cspm.models import Finding, Resource

ROOT_DIR: Path = Path(__file__).resolve().parent.parent
RULES_AZURE_DIR: Path = ROOT_DIR / "rules" / "azure"
FIXTURES_DIR: Path = ROOT_DIR / "fixtures"
AZURE_INSECURE: Path = FIXTURES_DIR / "azure_insecure.json"
AZURE_SECURE: Path = FIXTURES_DIR / "azure_secure.json"


@pytest.fixture
def test_engine(tmp_path: Path) -> Engine:
    db_file = tmp_path / "test_azure.db"
    engine = get_engine(db_file)
    init_db(engine)
    return engine


@pytest.fixture
def client(test_engine: Engine) -> TestClient:
    app = create_app(db_engine=test_engine, enable_scheduler=False)
    with TestClient(app) as tc:
        yield tc


def test_azure_rules_structure_and_cis_ids() -> None:
    rules = load_rules(RULES_AZURE_DIR)
    assert len(rules) == 8

    expected_cis_ids = {"3.1", "3.8", "3.7", "3.6", "6.1", "6.2", "6.3", "1.21"}
    cis_ids_found = {r.cis_id for r in rules}
    assert cis_ids_found == expected_cis_ids

    expected_categories = {
        "weak controls",
        "exposed resources",
        "insecure network",
        "excessive IAM",
    }
    categories_found = {r.category for r in rules}
    assert categories_found.issubset(expected_categories)
    assert len(categories_found) == 4

    for rule in rules:
        assert rule.id.startswith("azure-")
        assert rule.title
        assert rule.category in expected_categories
        assert rule.severity in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        assert rule.cis_id in expected_cis_ids
        assert rule.resource_type in {
            "storage_account",
            "network_security_group",
            "role_assignment",
        }
        assert rule.condition
        assert rule.remediation_text
        assert getattr(rule, "azure_cli_fix", "") != ""
        assert rule.terraform_fix


def test_azure_storage_collector_fixture() -> None:
    collector = AzureStorageCollector(AZURE_INSECURE)
    resources = collector.collect()
    assert len(resources) == 3
    assert all(isinstance(r, Resource) for r in resources)
    assert all(r.provider == "azure" for r in resources)
    assert all(r.type == "storage_account" for r in resources)

    res_map = {r.name: r for r in resources}
    insecure1 = res_map["insecurestorage1"]
    assert insecure1.config["enable_https_traffic_only"] is False
    assert insecure1.config["minimum_tls_version"] == "TLS1_0"
    assert insecure1.config["allow_blob_public_access"] is True
    assert insecure1.config["blob_soft_delete_enabled"] is False


def test_azure_nsg_collector_fixture() -> None:
    collector = AzureNSGCollector(AZURE_INSECURE)
    resources = collector.collect()
    assert len(resources) == 2
    assert all(isinstance(r, Resource) for r in resources)
    assert all(r.provider == "azure" for r in resources)
    assert all(r.type == "network_security_group" for r in resources)

    res_map = {r.name: r for r in resources}
    insecure_nsg = res_map["insecure-nsg-1"]
    rules = insecure_nsg.config["security_rules"]
    assert len(rules) == 3
    ports = {r["destination_port"] for r in rules}
    assert 22 in ports
    assert 3389 in ports
    assert "*" in ports


def test_azure_role_assignment_collector_fixture() -> None:
    collector = AzureRoleAssignmentCollector(AZURE_INSECURE)
    resources = collector.collect()
    assert len(resources) == 3
    assert all(isinstance(r, Resource) for r in resources)
    assert all(r.provider == "azure" for r in resources)
    assert all(r.type == "role_assignment" for r in resources)

    res_map = {r.name: r for r in resources}
    excessive_owner = res_map["ra-excessive-owner-1"]
    assert excessive_owner.config["role_definition_name"] == "Owner"
    assert excessive_owner.config["scope_type"] == "subscription"
    assert excessive_owner.config["is_excessive"] is True


def test_azure_aggregate_collector_fixture() -> None:
    collector = AzureCollector(AZURE_INSECURE)
    resources = collector.collect()
    assert len(resources) == 8
    assert all(isinstance(r, Resource) for r in resources)
    assert all(r.provider == "azure" for r in resources)
    types = {r.type for r in resources}
    assert types == {"storage_account", "network_security_group", "role_assignment"}


def test_azure_rule_engine_evaluate_insecure_fixture() -> None:
    engine = RuleEngine.from_directory(RULES_AZURE_DIR)
    collector = AzureCollector(AZURE_INSECURE)
    resources = collector.collect()

    findings = engine.evaluate(resources)
    assert len(findings) == 10
    assert all(isinstance(f, Finding) for f in findings)
    assert all(f.status == "FAIL" for f in findings)
    assert all(f.provider == "azure" for f in findings)

    triggered_rule_ids = {f.rule_id for f in findings}
    rule_ids = {r.id for r in engine.rules}
    assert triggered_rule_ids == rule_ids

    severities = {f.severity for f in findings}
    assert "CRITICAL" in severities
    assert "HIGH" in severities
    assert "MEDIUM" in severities


def test_azure_rule_engine_evaluate_secure_fixture() -> None:
    engine = RuleEngine.from_directory(RULES_AZURE_DIR)
    collector = AzureCollector(AZURE_SECURE)
    resources = collector.collect()

    findings = engine.evaluate(resources)
    assert len(findings) == 0


def test_azure_scan_api(client: TestClient) -> None:
    scan_resp = client.post(
        "/scan",
        json={"fixture_path": str(AZURE_INSECURE), "provider": "azure"},
    )
    assert scan_resp.status_code == 200
    scan_data: dict[str, Any] = scan_resp.json()
    assert scan_data["findings_count"] == 10
    assert scan_data["score"] < 100.0

    findings_resp = client.get(f"/findings/{scan_data['id']}")
    assert findings_resp.status_code == 200
    findings = findings_resp.json()
    assert len(findings) == 10
    assert all(f["provider"] == "azure" for f in findings)
    assert all(f["azure_cli_fix"] != "" for f in findings)
