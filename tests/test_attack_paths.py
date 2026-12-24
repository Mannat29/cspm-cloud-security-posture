"""Tests for cspm.graph.attack_paths and the /attack-paths API endpoint."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from cspm.api.app import create_app
from cspm.db.service import get_engine, init_db
from cspm.graph.attack_paths import (
    AttackPathReport,
    build_graph,
    find_attack_paths,
)
from cspm.models import Resource

ROOT_DIR: Path = Path(__file__).resolve().parent.parent
FIXTURES_DIR: Path = ROOT_DIR / "fixtures"
INSECURE_FIXTURE: str = str(FIXTURES_DIR / "aws_insecure.json")


def _load_resources(path: str) -> list[Resource]:
    with open(path) as f:
        raw: list[dict] = json.load(f)
    return [Resource(**r) for r in raw]


# ── unit tests ──────────────────────────────────────────────────────────
class TestBuildGraph:
    def test_internet_node_exists(self) -> None:
        resources = _load_resources(INSECURE_FIXTURE)
        g = build_graph(resources)
        assert "internet" in g.nodes

    def test_public_ec2_exposed(self) -> None:
        resources = _load_resources(INSECURE_FIXTURE)
        g = build_graph(resources)
        ec2_public = "arn:aws:ec2:us-east-1:123456789012:instance/i-0a1b2c3d4e5f00001"
        # Public EC2 should have internet -> sg -> ec2 or internet -> ec2
        assert g.has_node(ec2_public)

    def test_sensitive_nodes_detected(self) -> None:
        resources = _load_resources(INSECURE_FIXTURE)
        g = build_graph(resources)
        sensitive = [n for n, d in g.nodes(data=True) if d.get("sensitive")]
        assert len(sensitive) >= 1
        # customer-data-bucket and rds instances should be sensitive
        customer_bucket = "arn:aws:s3:::customer-data-bucket"
        assert customer_bucket in sensitive


class TestFindAttackPaths:
    def test_finds_internet_to_customer_data(self) -> None:
        """The key scenario: internet -> public EC2 -> admin role -> customer-data bucket."""
        resources = _load_resources(INSECURE_FIXTURE)
        report: AttackPathReport = find_attack_paths(resources)
        assert len(report.paths) > 0

        # At least one path should target the customer-data-bucket
        bucket_paths = [
            p for p in report.paths
            if p.target == "arn:aws:s3:::customer-data-bucket"
        ]
        assert len(bucket_paths) > 0, "Expected attack path to customer-data-bucket"

        # The path should go through the admin-role (misconfiguration)
        admin_role = "arn:aws:iam::123456789012:role/admin-role"
        found_via_admin = any(admin_role in p.path for p in bucket_paths)
        assert found_via_admin, "Expected path through admin-role"

    def test_paths_ranked_by_risk(self) -> None:
        resources = _load_resources(INSECURE_FIXTURE)
        report = find_attack_paths(resources)
        scores = [p.risk_score for p in report.paths]
        assert scores == sorted(scores, reverse=True)

    def test_paths_pass_through_misconfiguration(self) -> None:
        resources = _load_resources(INSECURE_FIXTURE)
        report = find_attack_paths(resources)
        g = build_graph(resources)
        for ap in report.paths:
            inner_nodes = ap.path[1:-1]
            has_misconfig = any(
                g.nodes[n].get("misconfigured") for n in inner_nodes
            )
            assert has_misconfig, f"Path {ap.path} has no misconfigured node"

    def test_report_counts(self) -> None:
        resources = _load_resources(INSECURE_FIXTURE)
        report = find_attack_paths(resources)
        assert report.node_count > 0
        assert report.edge_count > 0


# ── API tests ───────────────────────────────────────────────────────────
@pytest.fixture
def test_engine(tmp_path: Path) -> Engine:
    db_file = tmp_path / "test_graph.db"
    engine = get_engine(db_file)
    init_db(engine)
    return engine


@pytest.fixture
def client(test_engine: Engine) -> TestClient:
    app = create_app(db_engine=test_engine, enable_scheduler=False)
    with TestClient(app) as tc:
        yield tc


class TestAttackPathsAPI:
    def test_post_attack_paths(self, client: TestClient) -> None:
        resp = client.post(
            "/attack-paths",
            json={"fixture_path": INSECURE_FIXTURE},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "paths" in data
        assert len(data["paths"]) > 0
        assert data["node_count"] > 0
        assert data["edge_count"] > 0

    def test_attack_path_structure(self, client: TestClient) -> None:
        resp = client.post(
            "/attack-paths",
            json={"fixture_path": INSECURE_FIXTURE},
        )
        path = resp.json()["paths"][0]
        assert "path" in path
        assert "edges" in path
        assert "risk_score" in path
        assert "target" in path
        assert "target_type" in path
        assert path["path"][0] == "internet"
