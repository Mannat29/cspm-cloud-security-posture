from pathlib import Path
from typing import Generator
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from cspm.api.app import create_app
from cspm.db.service import get_engine, init_db
from cspm.reports.compliance import (
    build_compliance_report_data,
    generate_compliance_html,
    generate_compliance_pdf,
    get_compliance_report,
)

ROOT_DIR: Path = Path(__file__).resolve().parent.parent
FIXTURES_DIR: Path = ROOT_DIR / "fixtures"
INSECURE_FIXTURE: str = str(FIXTURES_DIR / "aws_insecure.json")
SECURE_FIXTURE: str = str(FIXTURES_DIR / "aws_secure.json")


@pytest.fixture
def test_engine(tmp_path: Path) -> Engine:
    db_file = tmp_path / "test_reports.db"
    engine = get_engine(db_file)
    init_db(engine)
    return engine


@pytest.fixture
def client(test_engine: Engine) -> Generator[TestClient, None, None]:
    app = create_app(db_engine=test_engine, enable_scheduler=False)
    with TestClient(app) as tc:
        yield tc


def test_build_compliance_report_data(client: TestClient, test_engine: Engine) -> None:
    # 1. Trigger two scans to ensure trend data is populated
    scan_res1 = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    assert scan_res1.status_code == 200
    scan_id1 = scan_res1.json()["id"]

    scan_res2 = client.post("/scan", json={"fixture_path": SECURE_FIXTURE})
    assert scan_res2.status_code == 200
    scan_id2 = scan_res2.json()["id"]

    data = build_compliance_report_data(scan_id1, engine=test_engine)

    assert data.scan_id == scan_id1
    assert data.provider == "aws"
    assert data.score < 100.0
    assert data.total_controls > 0
    assert data.failed_controls > 0
    assert data.passed_controls >= 0
    assert data.compliance_rate <= 100.0

    # Controls pass/fail check
    statuses = {c.status for c in data.controls}
    assert "FAIL" in statuses
    assert all(c.cis_id != "" for c in data.controls)

    # Top risks
    assert len(data.top_risks) > 0
    assert "risk_score" in data.top_risks[0]
    assert "remediation" in data.top_risks[0]

    # Trend check
    assert len(data.trend) == 2
    assert data.trend[0].scan_id == scan_id1
    assert data.trend[1].scan_id == scan_id2


def test_generate_compliance_html(client: TestClient, test_engine: Engine) -> None:
    scan_res = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    scan_id = scan_res.json()["id"]

    html_content = get_compliance_report(scan_id, report_format="html", engine=test_engine)
    assert isinstance(html_content, str)
    assert "<!DOCTYPE html>" in html_content
    assert "CIS Benchmark Compliance Report" in html_content
    assert scan_id in html_content
    assert "FAIL" in html_content
    assert "Posture Score Trend" in html_content
    assert "Top Security Risks" in html_content

    # Secure fixture provides PASS controls
    scan_res_secure = client.post("/scan", json={"fixture_path": SECURE_FIXTURE})
    scan_id_secure = scan_res_secure.json()["id"]
    html_secure = get_compliance_report(scan_id_secure, report_format="html", engine=test_engine)
    assert "PASS" in html_secure


def test_generate_compliance_pdf(client: TestClient, test_engine: Engine) -> None:
    scan_res = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    scan_id = scan_res.json()["id"]

    pdf_bytes = get_compliance_report(scan_id, report_format="pdf", engine=test_engine)
    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 500


def test_reports_api_endpoints(client: TestClient) -> None:
    scan_res = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    scan_id = scan_res.json()["id"]

    # HTML endpoint
    resp_html = client.get(f"/reports/{scan_id}/html")
    assert resp_html.status_code == 200
    assert "text/html" in resp_html.headers.get("content-type", "")
    assert "<!DOCTYPE html>" in resp_html.text

    # PDF endpoint
    resp_pdf = client.get(f"/reports/{scan_id}/pdf")
    assert resp_pdf.status_code == 200
    assert "application/pdf" in resp_pdf.headers.get("content-type", "")
    assert resp_pdf.content.startswith(b"%PDF-")
    assert f'filename="compliance_report_{scan_id}.pdf"' in resp_pdf.headers.get("content-disposition", "")

    # Not found handling
    nf_html = client.get("/reports/non-existent-scan-id/html")
    assert nf_html.status_code == 404

    nf_pdf = client.get("/reports/non-existent-scan-id/pdf")
    assert nf_pdf.status_code == 404
