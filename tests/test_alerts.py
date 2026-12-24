from pathlib import Path
from typing import Generator
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from cspm.alerts.service import (
    check_and_notify_scan,
    find_new_critical_findings,
    format_alert_text,
    notify_new_critical_findings,
    send_slack_webhook,
    send_telegram_webhook,
)
from cspm.api.app import create_app
from cspm.db.service import get_engine, init_db, save_scan
from cspm.models import Finding

ROOT_DIR: Path = Path(__file__).resolve().parent.parent
FIXTURES_DIR: Path = ROOT_DIR / "fixtures"
INSECURE_FIXTURE: str = str(FIXTURES_DIR / "aws_insecure.json")
SECURE_FIXTURE: str = str(FIXTURES_DIR / "aws_secure.json")


@pytest.fixture
def test_engine(tmp_path: Path) -> Engine:
    db_file = tmp_path / "test_alerts.db"
    engine = get_engine(db_file)
    init_db(engine)
    return engine


@pytest.fixture
def client(test_engine: Engine) -> Generator[TestClient, None, None]:
    app = create_app(db_engine=test_engine, enable_scheduler=False)
    with TestClient(app) as tc:
        yield tc


def _create_finding(
    rule_id: str = "sg-all-ports-open",
    resource_id: str = "sg-123",
    severity: str = "CRITICAL",
    status: str = "FAIL",
    cis_id: str = "5.1",
    title: str = "Open Security Group",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        resource_id=resource_id,
        severity=severity,
        cis_id=cis_id,
        title=title,
        remediation="Restrict inbound rules",
        status=status,
        risk_score=10.0,
    )


def test_find_new_critical_findings() -> None:
    # 1. No previous scan -> empty list
    f1 = _create_finding(rule_id="r1", resource_id="res1", severity="CRITICAL")
    assert find_new_critical_findings([f1], previous_findings=None) == []

    # 2. Previous scan has no criticals, current has one -> detected
    prev = [_create_finding(rule_id="r2", resource_id="res2", severity="MEDIUM")]
    curr = [f1]
    new_crits = find_new_critical_findings(curr, previous_findings=prev)
    assert len(new_crits) == 1
    assert new_crits[0].rule_id == "r1"

    # 3. Same critical finding in both -> not new
    curr2 = [f1]
    prev2 = [f1]
    assert find_new_critical_findings(curr2, previous_findings=prev2) == []

    # 4. Severity changed from HIGH to CRITICAL -> detected as new critical
    f_high = _create_finding(rule_id="r1", resource_id="res1", severity="HIGH")
    f_crit = _create_finding(rule_id="r1", resource_id="res1", severity="CRITICAL")
    assert len(find_new_critical_findings([f_crit], previous_findings=[f_high])) == 1

    # 5. Non-critical new findings are ignored
    f_med = _create_finding(rule_id="r3", resource_id="res3", severity="MEDIUM")
    assert find_new_critical_findings([f_med], previous_findings=[]) == []


def test_format_alert_text() -> None:
    f = _create_finding()
    text = format_alert_text([f], scan_id="scan-xyz")
    assert "scan-xyz" in text
    assert "Open Security Group" in text
    assert "sg-123" in text
    assert "5.1" in text


@patch("httpx.post")
def test_send_slack_webhook(mock_post: MagicMock, monkeypatch: pytest.MonkeyPatch) -> None:
    mock_post.return_value = MagicMock(is_success=True, status_code=200)

    f = _create_finding()

    # Without URL or env var
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("CSPM_SLACK_WEBHOOK_URL", raising=False)
    assert not send_slack_webhook([f])

    # With explicit URL
    res = send_slack_webhook([f], webhook_url="https://hooks.slack.com/services/test")
    assert res is True
    mock_post.assert_called_once()
    payload = mock_post.call_args.kwargs["json"]
    assert "text" in payload
    assert "blocks" in payload

    # With env var
    mock_post.reset_mock()
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/env")
    res_env = send_slack_webhook([f])
    assert res_env is True
    assert mock_post.call_args.args[0] == "https://hooks.slack.com/services/env"


@patch("httpx.post")
def test_send_telegram_webhook(mock_post: MagicMock, monkeypatch: pytest.MonkeyPatch) -> None:
    mock_post.return_value = MagicMock(is_success=True, status_code=200)

    f = _create_finding()

    # 1. Direct webhook URL
    res_url = send_telegram_webhook(
        [f], webhook_url="https://api.telegram.org/custom-webhook"
    )
    assert res_url is True
    assert mock_post.call_args.args[0] == "https://api.telegram.org/custom-webhook"

    # 2. Bot token + Chat ID via params
    mock_post.reset_mock()
    res_bot = send_telegram_webhook(
        [f], bot_token="test_token_123", chat_id="chat_456"
    )
    assert res_bot is True
    assert "https://api.telegram.org/bottest_token_123/sendMessage" == mock_post.call_args.args[0]
    payload = mock_post.call_args.kwargs["json"]
    assert payload["chat_id"] == "chat_456"
    assert "text" in payload

    # 3. Via environment variables
    mock_post.reset_mock()
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "env_token")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "env_chat")
    res_env = send_telegram_webhook([f])
    assert res_env is True
    assert "https://api.telegram.org/botenv_token/sendMessage" == mock_post.call_args.args[0]


@patch("cspm.alerts.service.notify_new_critical_findings")
def test_check_and_notify_scan(
    mock_notify: MagicMock,
    test_engine: Engine,
) -> None:
    # Scan 1: baseline (no criticals)
    f_med = _create_finding(rule_id="r1", resource_id="res1", severity="MEDIUM")
    scan1_id = save_scan(
        score=90.0,
        findings=[f_med],
        engine=test_engine,
    )

    # Scan 2: introduces new critical
    f_crit = _create_finding(rule_id="r2", resource_id="res2", severity="CRITICAL")
    scan2_id = save_scan(
        score=50.0,
        findings=[f_med, f_crit],
        engine=test_engine,
    )

    new_crits = check_and_notify_scan(scan2_id, engine=test_engine)
    assert len(new_crits) == 1
    assert new_crits[0].rule_id == "r2"
    mock_notify.assert_called_once()
    assert mock_notify.call_args.kwargs["scan_id"] == scan2_id


@patch("cspm.alerts.service.send_slack_webhook")
def test_api_scan_alert_trigger(
    mock_slack: MagicMock,
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mock_slack.return_value = True
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/dummy")

    # First scan: secure (few/no criticals)
    r1 = client.post("/scan", json={"fixture_path": SECURE_FIXTURE})
    assert r1.status_code == 200

    # Second scan: insecure (has critical findings)
    r2 = client.post("/scan", json={"fixture_path": INSECURE_FIXTURE})
    assert r2.status_code == 200

    # Should have triggered slack alert because insecure scan introduced critical findings
    assert mock_slack.call_count >= 1
