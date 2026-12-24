from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from cspm.api.app import create_app
from cspm.api.scheduler import configure_scheduler, get_scheduler, run_scheduled_scan
from cspm.db.service import get_engine, init_db

ROOT_DIR: Path = Path(__file__).resolve().parent.parent
FIXTURES_DIR: Path = ROOT_DIR / "fixtures"
INSECURE_FIXTURE: str = str(FIXTURES_DIR / "aws_insecure.json")
SECURE_FIXTURE: str = str(FIXTURES_DIR / "aws_secure.json")


@pytest.fixture
def test_engine(tmp_path: Path) -> Engine:
    db_file = tmp_path / "test_api.db"
    engine = get_engine(db_file)
    init_db(engine)
    return engine


@pytest.fixture
def client(test_engine: Engine) -> TestClient:
    app = create_app(db_engine=test_engine, enable_scheduler=False)
    with TestClient(app) as test_client:
        yield test_client


def test_post_scan(client: TestClient) -> None:
    response = client.post(
        "/scan",
        json={"fixture_path": INSECURE_FIXTURE, "provider": "aws"},
    )
    assert response.status_code == 200
    data = response.json()
    assert "id" in data
    assert "scan_id" in data
    assert data["findings_count"] > 0
    assert data["score"] < 100.0
    assert len(data["findings"]) == data["findings_count"]


def test_get_scans(client: TestClient) -> None:
    client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    response = client.get("/scans")
    assert response.status_code == 200
    scans = response.json()
    assert isinstance(scans, list)
    assert len(scans) >= 1
    assert "id" in scans[0]
    assert "score" in scans[0]
    assert "timestamp" in scans[0]


def test_get_findings_success_and_not_found(client: TestClient) -> None:
    scan_res = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    scan_id = scan_res.json()["id"]

    findings_res = client.get(f"/findings/{scan_id}")
    assert findings_res.status_code == 200
    findings = findings_res.json()
    assert isinstance(findings, list)
    assert len(findings) > 0
    assert findings[0]["resource_id"] is not None

    not_found_res = client.get("/findings/non-existent-scan-id")
    assert not_found_res.status_code == 404


def test_get_drift(client: TestClient) -> None:
    scan_a = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE}).json()["id"]
    scan_b = client.post("/scan", json={"fixture_path": SECURE_FIXTURE}).json()["id"]

    drift_res = client.get(f"/drift/{scan_a}/{scan_b}")
    assert drift_res.status_code == 200
    drift_data = drift_res.json()
    assert drift_data["baseline_scan_id"] == scan_a
    assert drift_data["current_scan_id"] == scan_b
    assert len(drift_data["resolved"]) > 0

    err_res = client.get(f"/drift/{scan_a}/missing-scan")
    assert err_res.status_code == 404


def test_get_score_trend(client: TestClient) -> None:
    client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    client.post("/scan", json={"fixture_path": SECURE_FIXTURE})

    trend_res = client.get("/score-trend")
    assert trend_res.status_code == 200
    trend = trend_res.json()
    assert isinstance(trend, list)
    assert len(trend) == 2
    assert "scan_id" in trend[0]
    assert "score" in trend[0]
    assert "timestamp" in trend[0]


def test_post_rescan(client: TestClient) -> None:
    first_scan = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE}).json()
    first_scan_id = first_scan["id"]

    rescan_res = client.post(
        "/rescan",
        json={"previous_scan_id": first_scan_id, "fixture_path": SECURE_FIXTURE},
    )
    assert rescan_res.status_code == 200
    data = rescan_res.json()
    assert "scan_id" in data
    assert data["fixed_count"] == first_scan["findings_count"]
    assert data["score"] == 100.0

    not_found_res = client.post(
        "/rescan",
        json={"previous_scan_id": "nonexistent-id"},
    )
    assert not_found_res.status_code == 404


def test_apscheduler_scheduled_scan(test_engine: Engine) -> None:
    scan_id = run_scheduled_scan(
        fixture_path=INSECURE_FIXTURE,
        engine=test_engine,
    )
    assert scan_id is not None

    sched = get_scheduler()
    configure_scheduler(sched, interval_hours=12, fixture_path=INSECURE_FIXTURE, engine=test_engine)
    job = sched.get_job("scheduled_scan")
    assert job is not None


def test_get_report_download(client: TestClient) -> None:
    client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    res_latest = client.get("/reports/latest/html")
    assert res_latest.status_code == 200
    assert "text/html" in res_latest.headers.get("content-type", "")
    assert "attachment" in res_latest.headers.get("content-disposition", "")
    assert "Compliance Report" in res_latest.text


def test_get_compliance_endpoint(client: TestClient) -> None:
    client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    res = client.get("/compliance/latest")
    assert res.status_code == 200
    data = res.json()
    assert "compliance_rate" in data
    assert "total_controls" in data
    assert "controls" in data
    assert len(data["controls"]) > 0
    assert data["controls"][0]["status"] in ("PASS", "FAIL")


def test_settings_endpoints(client: TestClient) -> None:
    get_res = client.get("/settings")
    assert get_res.status_code == 200
    assert "auto_scan_interval" in get_res.json()

    post_res = client.post(
        "/settings",
        json={
            "auto_scan_interval": "6h",
            "slack_webhook": "https://hooks.slack.com/services/test/123",
            "telegram_webhook": "https://api.telegram.org/bot123/sendMessage",
        },
    )
    assert post_res.status_code == 200
    data = post_res.json()
    assert data["auto_scan_interval"] == "6h"
    assert data["slack_webhook"] == "https://hooks.slack.com/services/test/123"

    # Turn off
    off_res = client.post("/settings", json={"auto_scan_interval": "off"})
    assert off_res.status_code == 200
    assert off_res.json()["auto_scan_interval"] == "off"


def test_score_trend_deduplication(client: TestClient) -> None:
    # Scan insecure
    client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    # Scan same insecure fixture again (identical findings)
    client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})

    trend_res = client.get("/score-trend")
    assert trend_res.status_code == 200
    trend = trend_res.json()
    # Identical findings scan is deduplicated, so only 1 point
    assert len(trend) == 1

    # Scan secure fixture (different findings)
    client.post("/scan", json={"fixture_path": SECURE_FIXTURE})
    trend_res2 = client.get("/score-trend")
    assert len(trend_res2.json()) == 2

