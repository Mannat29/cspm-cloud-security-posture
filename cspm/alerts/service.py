from datetime import datetime
import os
from typing import Any
import httpx
from sqlalchemy import Engine

from cspm.db.service import get_engine, get_findings, get_scans
from cspm.models import Finding, Scan


def find_new_critical_findings(
    current_findings: list[Finding],
    previous_findings: list[Finding] | None = None,
) -> list[Finding]:
    """Identify findings in current scan that are newly Critical compared to previous scan."""
    if previous_findings is None:
        return []

    prev_critical_keys: set[tuple[str, str]] = {
        (f.rule_id, f.resource_id)
        for f in previous_findings
        if f.severity.upper() == "CRITICAL"
        and f.status.upper() in {"FAIL", "OPEN", "STILL_OPEN", "NEW"}
    }

    new_criticals: list[Finding] = []
    for f in current_findings:
        if f.severity.upper() == "CRITICAL" and f.status.upper() in {
            "FAIL",
            "OPEN",
            "STILL_OPEN",
            "NEW",
        }:
            if (f.rule_id, f.resource_id) not in prev_critical_keys:
                new_criticals.append(f)

    return new_criticals


def format_alert_text(findings: list[Finding], scan_id: str | None = None) -> str:
    lines: list[str] = [
        f"🚨 *[CSPM ALERT] {len(findings)} New Critical Security Finding(s) Detected!*",
    ]
    if scan_id:
        lines.append(f"*Scan ID:* `{scan_id}`")

    for idx, f in enumerate(findings, start=1):
        lines.append(f"\n*{idx}. {f.title}*")
        lines.append(f"• *CIS Control:* `{f.cis_id}` | *Rule:* `{f.rule_id}`")
        lines.append(f"• *Resource:* `{f.resource_id}` ({f.provider.upper()})")
        if getattr(f, "risk_score", 0.0) > 0:
            lines.append(f"• *Risk Score:* {f.risk_score:.1f}")
        if f.remediation:
            lines.append(f"• *Remediation:* {f.remediation}")

    return "\n".join(lines)


def send_slack_webhook(
    findings: list[Finding],
    webhook_url: str | None = None,
    scan_id: str | None = None,
) -> bool:
    url = (
        webhook_url
        or os.environ.get("SLACK_WEBHOOK_URL")
        or os.environ.get("CSPM_SLACK_WEBHOOK_URL")
    )
    if not url or not findings:
        return False

    text_msg = format_alert_text(findings, scan_id=scan_id)
    payload: dict[str, Any] = {
        "text": text_msg,
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"🚨 CSPM Alert: {len(findings)} New Critical Finding(s)",
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": text_msg,
                },
            },
        ],
    }

    try:
        resp = httpx.post(url, json=payload, timeout=10.0)
        return resp.is_success
    except Exception:
        return False


def send_telegram_webhook(
    findings: list[Finding],
    webhook_url: str | None = None,
    bot_token: str | None = None,
    chat_id: str | None = None,
    scan_id: str | None = None,
) -> bool:
    token = (
        bot_token
        or os.environ.get("TELEGRAM_BOT_TOKEN")
        or os.environ.get("CSPM_TELEGRAM_BOT_TOKEN")
    )
    cid = (
        chat_id
        or os.environ.get("TELEGRAM_CHAT_ID")
        or os.environ.get("CSPM_TELEGRAM_CHAT_ID")
    )
    custom_url = (
        webhook_url
        or os.environ.get("TELEGRAM_WEBHOOK_URL")
        or os.environ.get("CSPM_TELEGRAM_WEBHOOK_URL")
    )

    if not findings:
        return False

    text_msg = format_alert_text(findings, scan_id=scan_id)

    target_url: str
    payload: dict[str, Any]

    if token and cid:
        target_url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload = {
            "chat_id": cid,
            "text": text_msg,
            "parse_mode": "Markdown",
        }
    elif custom_url:
        target_url = custom_url
        payload = {"text": text_msg}
    else:
        return False

    try:
        resp = httpx.post(target_url, json=payload, timeout=10.0)
        return resp.is_success
    except Exception:
        return False


def notify_new_critical_findings(
    findings: list[Finding],
    scan_id: str | None = None,
    slack_webhook_url: str | None = None,
    telegram_webhook_url: str | None = None,
    telegram_bot_token: str | None = None,
    telegram_chat_id: str | None = None,
) -> dict[str, bool]:
    results: dict[str, bool] = {"slack": False, "telegram": False}
    if not findings:
        return results

    results["slack"] = send_slack_webhook(
        findings=findings,
        webhook_url=slack_webhook_url,
        scan_id=scan_id,
    )
    results["telegram"] = send_telegram_webhook(
        findings=findings,
        webhook_url=telegram_webhook_url,
        bot_token=telegram_bot_token,
        chat_id=telegram_chat_id,
        scan_id=scan_id,
    )
    return results


def check_and_notify_scan(
    scan_id: str,
    engine: Engine | None = None,
    previous_scan_id: str | None = None,
    slack_webhook_url: str | None = None,
    telegram_webhook_url: str | None = None,
    telegram_bot_token: str | None = None,
    telegram_chat_id: str | None = None,
) -> list[Finding]:
    """Check if new scan introduced any new Critical findings compared to previous scan and dispatch alerts."""
    eng: Engine = engine or get_engine()
    scans: list[Scan] = get_scans(engine=eng)

    prev_findings: list[Finding] | None = None
    if previous_scan_id is not None:
        prev_findings = get_findings(previous_scan_id, engine=eng)
    else:
        # Locate current scan in history and find chronologically previous scan
        ordered_scans = sorted(scans, key=lambda s: s.timestamp, reverse=True)
        current_idx = next(
            (idx for idx, s in enumerate(ordered_scans) if s.id == scan_id),
            None,
        )
        if current_idx is not None and current_idx + 1 < len(ordered_scans):
            prev_scan = ordered_scans[current_idx + 1]
            prev_findings = get_findings(prev_scan.id, engine=eng)

    curr_findings = get_findings(scan_id, engine=eng)
    new_criticals = find_new_critical_findings(curr_findings, prev_findings)

    if new_criticals:
        notify_new_critical_findings(
            findings=new_criticals,
            scan_id=scan_id,
            slack_webhook_url=slack_webhook_url,
            telegram_webhook_url=telegram_webhook_url,
            telegram_bot_token=telegram_bot_token,
            telegram_chat_id=telegram_chat_id,
        )

    return new_criticals
