"""Tests for the dashboard API client against the real FastAPI app."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from cspm.api.app import create_app
from cspm.db.service import get_engine, init_db

ROOT_DIR: Path = Path(__file__).resolve().parent.parent
FIXTURES_DIR: Path = ROOT_DIR / "fixtures"
INSECURE_FIXTURE: str = str(FIXTURES_DIR / "aws_insecure.json")
SECURE_FIXTURE: str = str(FIXTURES_DIR / "aws_secure.json")


@pytest.fixture
def test_engine(tmp_path: Path) -> Engine:
    db_file = tmp_path / "test_dashboard.db"
    engine = get_engine(db_file)
    init_db(engine)
    return engine


@pytest.fixture
def client(test_engine: Engine) -> Generator[TestClient, None, None]:
    app = create_app(db_engine=test_engine, enable_scheduler=False)
    with TestClient(app) as tc:
        yield tc


def test_overview_data(client: TestClient) -> None:
    scan_resp = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    assert scan_resp.status_code == 200
    scan: dict[str, Any] = scan_resp.json()

    scans = client.get("/scans").json()
    assert len(scans) >= 1
    assert scans[0]["score"] == scan["score"]

    findings: list[dict[str, Any]] = client.get(f"/findings/{scan['id']}").json()
    assert len(findings) == scan["findings_count"]

    # Verify extra fields persisted for dashboard
    f0 = findings[0]
    assert "category" in f0
    assert "aws_cli_fix" in f0
    assert "terraform_fix" in f0
    assert f0["category"] != ""


def test_findings_filters(client: TestClient) -> None:
    scan = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE}).json()
    findings: list[dict[str, Any]] = client.get(f"/findings/{scan['id']}").json()

    severities = {f["severity"] for f in findings}
    assert severities.issubset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})

    categories = {f["category"] for f in findings}
    assert len(categories) >= 2


def test_trend_data(client: TestClient) -> None:
    client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    client.post("/scan", json={"fixture_path": SECURE_FIXTURE})

    trend: list[dict[str, Any]] = client.get("/score-trend").json()
    assert len(trend) == 2
    assert all("score" in t and "timestamp" in t for t in trend)


def test_drift_data(client: TestClient) -> None:
    a = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE}).json()["id"]
    b = client.post("/scan", json={"fixture_path": SECURE_FIXTURE}).json()["id"]

    drift: dict[str, Any] = client.get(f"/drift/{a}/{b}").json()
    assert drift["baseline_scan_id"] == a
    assert drift["current_scan_id"] == b
    assert len(drift["resolved"]) > 0


def test_dashboard_report_endpoints(client: TestClient) -> None:
    scan_id = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE}).json()["id"]

    html_resp = client.get(f"/reports/{scan_id}/html")
    assert html_resp.status_code == 200
    assert "<!DOCTYPE html>" in html_resp.text

    pdf_resp = client.get(f"/reports/{scan_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF-")

