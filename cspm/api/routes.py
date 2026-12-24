import os
from pathlib import Path
from typing import Any
import boto3
from botocore.exceptions import ClientError, EndpointConnectionError, NoCredentialsError
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import HTMLResponse
from sqlalchemy import Engine

from cspm.alerts.service import check_and_notify_scan
from cspm.api.scheduler import update_scheduler_interval
from cspm.api.schemas import (
    AttackPathsRequest,
    CISComplianceResponse,
    CISControlItem,
    ConnectRequest,
    ConnectResponse,
    DisconnectRequest,
    DisconnectResponse,
    RescanRequest,
    RescanResponse,
    ScanRequest,
    ScanResponse,
    ScoreTrendItem,
    SettingsPayload,
    SettingsResponse,
)
from cspm.api.session_manager import (
    LiveSession,
    create_session,
    delete_session,
    get_session,
)
from cspm.collectors.aws import AWSCollector
from cspm.collectors.azure import AzureCollector
from cspm.collectors.base import BaseCollector
from cspm.db.service import (
    delete_account_scans,
    get_engine,
    get_engine_for_mode,
    get_findings,
    get_scans,
    save_scan,
)
from cspm.engine.rule import RuleEngine
from cspm.graph.attack_paths import AttackPathReport, find_attack_paths
from cspm.models import Finding, Scan
from cspm.reports.compliance import build_compliance_report_data, get_compliance_report
from cspm.scoring.drift import DriftReport, detect_drift
from cspm.scoring.rescan import rescan
from cspm.scoring.posture import calculate_posture_score
from cspm.scoring.risk import calculate_severity_weight

_SEV_ORDER: dict[str, int] = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _apply_demo_stage(findings: list[Finding], stage: int) -> list[Finding]:
    """Sort findings by severity then title, and slice according to stage."""
    sorted_f = sorted(
        findings,
        key=lambda f: (_SEV_ORDER.get(str(f.severity).upper(), 99), f.title),
    )
    k = len(sorted_f)
    if stage == 0:
        return sorted_f
    elif stage == 1:
        return sorted_f[int(k * 0.25):]
    elif stage == 2 or stage == 5:
        return sorted_f[int(k * 0.50):]
    elif stage == 3:
        return sorted_f[int(k * 0.75):]
    elif stage == 4:
        return sorted_f[-2:] if k >= 2 else sorted_f
    return sorted_f

router = APIRouter()

_demo_settings: dict[str, Any] = {
    "auto_scan_interval": "off",
    "slack_webhook": "",
    "telegram_webhook": "",
}


def _resolve_engine(request: Request, mode: str = "demo") -> Engine:
    if hasattr(request.app.state, "engine") and request.app.state.engine is not None:
        return request.app.state.engine
    return get_engine_for_mode(mode)


def get_db(request: Request) -> Engine:
    if hasattr(request.app.state, "engine") and request.app.state.engine is not None:
        return request.app.state.engine
    return get_engine()


def _get_live_session(request: Request | None) -> LiveSession | None:
    if not request:
        return None
    sid = request.cookies.get("session_id") or request.headers.get("x-session-id")
    if not sid:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            sid = auth[7:].strip()
    return get_session(sid)


def _get_rules_dir(provider: str | None = None) -> Path:
    rules_root = Path(__file__).resolve().parent.parent.parent / "rules"
    if provider and (rules_root / provider).is_dir():
        return rules_root / provider
    return rules_root


@router.post("/connect", response_model=ConnectResponse)
def connect_endpoint(
    payload: ConnectRequest,
    response: Response,
) -> ConnectResponse:
    try:
        boto3_session = boto3.Session(
            aws_access_key_id=payload.access_key_id.strip(),
            aws_secret_access_key=payload.secret_access_key.strip(),
            aws_session_token=payload.session_token.strip() if payload.session_token else None,
            region_name=payload.region.strip(),
        )
        sts = boto3_session.client("sts")
        identity = sts.get_caller_identity()
    except (ClientError, EndpointConnectionError, NoCredentialsError):
        raise HTTPException(
            status_code=400,
            detail="Invalid AWS credentials or connection error. Please check your Access Key, Secret Key, and Region.",
        )
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Authentication failed: {str(e)}",
        )

    arn = identity.get("Arn", "")
    user_id = identity.get("UserId", "")
    account_id = str(identity.get("Account", ""))
    if arn.endswith(":root") or user_id == account_id:
        raise HTTPException(
            status_code=400,
            detail="Root user credentials are not allowed for security reasons. Please connect using an IAM user with SecurityAudit permissions.",
        )

    try:
        ec2 = boto3_session.client("ec2")
        ec2.describe_security_groups(MaxResults=5)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in ("UnauthorizedOperation", "AccessDenied", "AuthFailure"):
            raise HTTPException(
                status_code=400,
                detail="Missing EC2 read permissions (ec2:DescribeSecurityGroups). Attach the SecurityAudit policy to this IAM user.",
            )
    except Exception:
        pass

    try:
        s3 = boto3_session.client("s3")
        s3.list_buckets()
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in ("AccessDenied", "AllAccessDisabled"):
            raise HTTPException(
                status_code=400,
                detail="Missing S3 read permissions (s3:ListAllMyBuckets). Attach the SecurityAudit policy to this IAM user.",
            )
    except Exception:
        pass

    try:
        iam = boto3_session.client("iam")
        iam.list_users(MaxItems=1)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in ("AccessDenied", "UnauthorizedOperation"):
            raise HTTPException(
                status_code=400,
                detail="Missing IAM read permissions (iam:ListUsers). Attach the SecurityAudit policy to this IAM user.",
            )
    except Exception:
        pass

    masked = f"••••{account_id[-4:]}" if len(account_id) >= 4 else "••••3496"
    live_session = create_session(
        account_id=account_id,
        account_id_masked=masked,
        region=payload.region.strip(),
        access_key_id=payload.access_key_id.strip(),
        secret_access_key=payload.secret_access_key.strip(),
        session_token=payload.session_token.strip() if payload.session_token else None,
    )

    response.set_cookie(
        key="session_id",
        value=live_session.session_id,
        httponly=True,
        samesite="lax",
        path="/",
        max_age=30 * 60,
    )

    return ConnectResponse(
        session_id=live_session.session_id,
        account_id_masked=masked,
        region=payload.region.strip(),
    )


@router.post("/disconnect", response_model=DisconnectResponse)
def disconnect_endpoint(
    request: Request,
    response: Response,
    payload: DisconnectRequest | None = None,
) -> DisconnectResponse:
    live_session = _get_live_session(request)
    deleted = False
    if live_session:
        if payload and payload.delete_data:
            eng = _resolve_engine(request, "live")
            delete_account_scans(live_session.account_id, engine=eng)
            deleted = True
        delete_session(live_session.session_id)
    response.delete_cookie(key="session_id", path="/")
    return DisconnectResponse(status="disconnected", deleted_data=deleted)


@router.get("/status")
def status_endpoint(
    request: Request,
    mode: str = "demo",
) -> dict[str, Any]:
    live_session = _get_live_session(request)
    mode_lower = mode.lower()

    if mode_lower in ("live", "real"):
        if live_session:
            return {
                "mode": "live",
                "connected": True,
                "badge": f"Live AWS {live_session.account_id_masked} · {live_session.region}",
                "account_id": live_session.account_id_masked,
                "region": live_session.region,
                "fixture_mode": False,
            }
        profile = os.environ.get("AWS_PROFILE")
        expected_acct = os.environ.get("CSPM_EXPECTED_ACCOUNT_ID")
        flag = os.environ.get("CSPM_FIXTURE_MODE", "").lower()
        if flag in ("0", "false", "no", "off") and (profile or expected_acct):
            try:
                region = os.environ.get("AWS_DEFAULT_REGION") or "ap-southeast-2"
                sess = boto3.Session(profile_name=profile, region_name=region)
                identity = sess.client("sts").get_caller_identity()
                acct = str(identity.get("Account", ""))
                masked = f"••••{acct[-4:]}" if len(acct) >= 4 else "••••3496"
                return {
                    "mode": "live",
                    "connected": True,
                    "badge": f"Live AWS {masked} · {region}",
                    "account_id": masked,
                    "region": region,
                    "fixture_mode": False,
                }
            except Exception:
                pass
        return {
            "mode": "live",
            "connected": False,
            "badge": "Not connected",
            "account_id": "",
            "region": "us-east-1",
            "fixture_mode": False,
        }

    return {
        "mode": "demo",
        "connected": live_session is not None,
        "badge": "Demo data",
        "live_account_id": live_session.account_id_masked if live_session else "",
        "live_region": live_session.region if live_session else "",
        "fixture_mode": True,
    }


@router.post("/scan", response_model=ScanResponse)
def scan_endpoint(
    request: Request,
    payload: ScanRequest | None = None,
) -> ScanResponse:
    mode = (payload.mode if payload and payload.mode else "demo").lower()
    db_engine = _resolve_engine(request, mode)

    collector: BaseCollector
    account_id: str = ""

    provider = (payload.provider if payload and payload.provider else "aws").lower()
    if mode in ("live", "real"):
        live_session = _get_live_session(request)
        if live_session:
            boto3_session = live_session.get_boto3_session()
            region_name = payload.region if payload and payload.region else live_session.region
            account_id = live_session.account_id
            collector = AWSCollector(boto3_session=boto3_session, region_name=region_name)
        else:
            flag = os.environ.get("CSPM_FIXTURE_MODE", "").lower()
            if flag in ("0", "false", "no", "off") or os.environ.get("AWS_PROFILE"):
                profile = os.environ.get("AWS_PROFILE")
                region_name = payload.region if payload and payload.region else (os.environ.get("AWS_DEFAULT_REGION") or "ap-southeast-2")
                sess = boto3.Session(profile_name=profile, region_name=region_name)
                try:
                    account_id = str(sess.client("sts").get_caller_identity().get("Account", ""))
                except Exception:
                    account_id = ""
                collector = AWSCollector(boto3_session=sess, region_name=region_name)
            else:
                raise HTTPException(
                    status_code=401,
                    detail="No active AWS session. Please connect your AWS account.",
                )
    else:
        has_custom_fixture = bool(payload and payload.fixture_path)
        fixture_path = payload.fixture_path if payload else None
        if not fixture_path:
            fixtures_dir = Path(__file__).resolve().parent.parent.parent / "fixtures"
            if provider == "azure":
                fixture_path = str(fixtures_dir / "azure_insecure.json")
            else:
                fixture_path = str(fixtures_dir / "aws_insecure.json")
        region_name = payload.region if payload and payload.region else "us-east-1"
        if provider == "azure":
            collector = AzureCollector(fixture_path=fixture_path, region_name=region_name)
        else:
            collector = AWSCollector(fixture_path=fixture_path, region_name=region_name)

    try:
        resources = collector.collect()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    rule_engine = RuleEngine.from_directory(_get_rules_dir(provider))
    scan, findings = rule_engine.scan(resources)

    scan_source: str = "live" if mode in ("live", "real") else "demo"
    stage: int = 0

    if scan_source == "demo":
        prev_scans = get_scans(engine=db_engine, provider=provider, source="demo")
        if payload and payload.stage is not None:
            stage = payload.stage % 6
            apply_stage = True
        elif has_custom_fixture:
            stage = 0
            apply_stage = False
        else:
            stage = len(prev_scans) % 6
            apply_stage = True

        if apply_stage:
            findings = _apply_demo_stage(findings, stage)
            applicable_checks = [
                (res, rule)
                for res in resources
                for rule in rule_engine.rules
                if getattr(rule, "resource_type", "") == res.type
            ]
            t_count = len(applicable_checks)
            w_total = sum(
                calculate_severity_weight(getattr(rule, "severity", "LOW"))
                for _, rule in applicable_checks
            )
            w_failed = sum(calculate_severity_weight(f.severity) for f in findings)
            p_count = max(0, t_count - len(findings))
            w_passed = max(0.0, w_total - w_failed)
            score_val = round((w_passed / w_total) * 100.0, 2) if w_total > 0 else 100.0
            scan.score = score_val
            scan.passed_checks = p_count
            scan.total_checks = t_count

    save_scan(
        scan_id=scan.id,
        account_id=account_id,
        timestamp=scan.timestamp,
        score=scan.score,
        passed_checks=getattr(scan, "passed_checks", 0),
        total_checks=getattr(scan, "total_checks", 0),
        resources=resources,
        findings=findings,
        provider=provider,
        source=scan_source,
        stage=stage,
        engine=db_engine,
    )

    slack_url = None
    tg_url = None
    if mode in ("live", "real"):
        live_session = _get_live_session(request)
        if live_session and hasattr(live_session, "settings"):
            slack_url = live_session.settings.get("slack_webhook") or None
            tg_url = live_session.settings.get("telegram_webhook") or None
    else:
        slack_url = _demo_settings.get("slack_webhook") or None
        tg_url = _demo_settings.get("telegram_webhook") or None

    try:
        check_and_notify_scan(
            scan.id,
            engine=db_engine,
            slack_webhook_url=slack_url,
            telegram_webhook_url=tg_url,
        )
    except Exception:
        pass

    return ScanResponse(
        id=scan.id,
        scan_id=scan.id,
        timestamp=scan.timestamp,
        score=scan.score,
        passed_checks=getattr(scan, "passed_checks", 0),
        total_checks=getattr(scan, "total_checks", 0),
        findings_count=len(findings),
        findings=findings,
        stage=stage,
        provider=provider,
        source=scan_source,
    )


@router.get("/scans", response_model=list[Scan])
def list_scans_endpoint(
    request: Request,
    mode: str = "demo",
    provider: str | None = None,
) -> list[Scan]:
    db_engine = _resolve_engine(request, mode)
    if mode.lower() in ("live", "real"):
        live_session = _get_live_session(request)
        account_id = live_session.account_id if live_session else None
        return get_scans(engine=db_engine, account_id=account_id, provider=provider)
    return get_scans(engine=db_engine, provider=provider)


@router.get("/findings/{scan_id}", response_model=list[Finding])
def get_findings_endpoint(
    scan_id: str,
    request: Request,
    mode: str = "demo",
    provider: str | None = None,
) -> list[Finding]:
    db_engine = _resolve_engine(request, mode)
    if mode.lower() in ("live", "real"):
        live_session = _get_live_session(request)
        account_id = live_session.account_id if live_session else None
        scans = get_scans(engine=db_engine, account_id=account_id, provider=provider)
    else:
        scans = get_scans(engine=db_engine, provider=provider)
    if not any(s.id == scan_id for s in scans):
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    return get_findings(scan_id, engine=db_engine)


@router.get("/drift/{a}/{b}", response_model=DriftReport)
def get_drift_endpoint(
    a: str,
    b: str,
    request: Request,
    mode: str = "demo",
    provider: str | None = None,
) -> DriftReport:
    db_engine = _resolve_engine(request, mode)
    if mode.lower() in ("live", "real"):
        live_session = _get_live_session(request)
        account_id = live_session.account_id if live_session else None
        existing_scan_ids = {s.id for s in get_scans(engine=db_engine, account_id=account_id, provider=provider)}
    else:
        existing_scan_ids = {s.id for s in get_scans(engine=db_engine, provider=provider)}
    if a not in existing_scan_ids:
        raise HTTPException(status_code=404, detail=f"Scan '{a}' not found")
    if b not in existing_scan_ids:
        raise HTTPException(status_code=404, detail=f"Scan '{b}' not found")
    return detect_drift(a, b, engine=db_engine)


@router.get("/score-trend", response_model=list[ScoreTrendItem])
def get_score_trend_endpoint(
    request: Request,
    mode: str = "demo",
    provider: str | None = None,
) -> list[ScoreTrendItem]:
    db_engine = _resolve_engine(request, mode)
    if mode.lower() in ("live", "real"):
        live_session = _get_live_session(request)
        account_id = live_session.account_id if live_session else None
        scans = get_scans(engine=db_engine, account_id=account_id, provider=provider)
    else:
        scans = get_scans(engine=db_engine, provider=provider)
    sorted_scans = sorted(scans, key=lambda s: s.timestamp)
    trend_items: list[ScoreTrendItem] = []
    prev_sig: set[tuple[str, str, str]] | None = None
    for s in sorted_scans:
        findings = get_findings(s.id, engine=db_engine)
        curr_sig = {(f.rule_id, f.resource_id, f.status) for f in findings}
        if prev_sig is not None and curr_sig == prev_sig:
            continue
        prev_sig = curr_sig
        trend_items.append(
            ScoreTrendItem(
                id=s.id,
                scan_id=s.id,
                timestamp=s.timestamp,
                score=s.score,
            )
        )
    return trend_items


@router.post("/rescan", response_model=RescanResponse)
def rescan_endpoint(
    payload: RescanRequest | None = None,
    db_engine: Engine = Depends(get_db),
) -> RescanResponse:
    prev_id = payload.previous_scan_id if payload else None
    fixture_path = payload.fixture_path if payload else None
    provider = (payload.provider if payload and payload.provider else "aws").lower()

    if prev_id is not None:
        scans = get_scans(engine=db_engine)
        if not any(s.id == prev_id for s in scans):
            raise HTTPException(
                status_code=404, detail=f"Previous scan '{prev_id}' not found"
            )

    collector: BaseCollector
    if provider == "azure":
        collector = AzureCollector(fixture_path=fixture_path)
    else:
        collector = AWSCollector(fixture_path=fixture_path)
    resources = collector.collect()
    rule_engine = RuleEngine.from_directory(_get_rules_dir(provider))

    res = rescan(
        current_resources=resources,
        previous_scan_id=prev_id,
        rule_engine=rule_engine,
        engine=db_engine,
        save=True,
    )

    try:
        check_and_notify_scan(res.scan_id, engine=db_engine, previous_scan_id=prev_id)
    except Exception:
        pass

    return RescanResponse(
        id=res.scan_id,
        scan_id=res.scan_id,
        score=res.score,
        fixed_count=len(res.fixed),
        still_open_count=len(res.still_open),
        new_count=len(res.new),
        fixed=res.fixed,
        still_open=res.still_open,
        new=res.new,
        findings=res.findings,
    )


@router.api_route("/attack-paths", methods=["GET", "POST"], response_model=AttackPathReport)
def attack_paths_endpoint(
    request: Request,
    mode: str = "demo",
    provider: str | None = None,
    payload: AttackPathsRequest | None = None,
) -> AttackPathReport:
    req_mode = (payload.mode if payload and payload.mode else mode).lower()
    if req_mode in ("live", "real"):
        live_session = _get_live_session(request)
        if live_session:
            boto3_session = live_session.get_boto3_session()
            region_name = payload.region if payload and payload.region else live_session.region
        else:
            flag = os.environ.get("CSPM_FIXTURE_MODE", "").lower()
            if flag in ("0", "false", "no", "off") or os.environ.get("AWS_PROFILE"):
                profile = os.environ.get("AWS_PROFILE")
                region_name = payload.region if payload and payload.region else (os.environ.get("AWS_DEFAULT_REGION") or "ap-southeast-2")
                boto3_session = boto3.Session(profile_name=profile, region_name=region_name)
            else:
                raise HTTPException(status_code=401, detail="No active AWS session.")
        collector = AWSCollector(boto3_session=boto3_session, region_name=region_name)
    else:
        fixture_path = payload.fixture_path if payload else None
        env_region = os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION")
        if env_region and (not payload or not payload.region or payload.region == "us-east-1"):
            region_name = env_region
        else:
            region_name = payload.region if payload and payload.region else (env_region or "us-east-1")
        provider_val = provider or (payload.provider if payload and payload.provider else "aws")
        provider_val = provider_val.lower()
        if provider_val == "azure":
            collector = AzureCollector(fixture_path=fixture_path, region_name=region_name)
        else:
            collector = AWSCollector(fixture_path=fixture_path, region_name=region_name)

    try:
        resources = collector.collect()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return find_attack_paths(resources)


@router.get("/reports/{scan_id}/html", response_class=HTMLResponse)
def get_report_html_endpoint(
    scan_id: str,
    request: Request,
    mode: str = "demo",
) -> HTMLResponse:
    db_engine = _resolve_engine(request, mode)
    if scan_id == "latest":
        if mode.lower() in ("live", "real"):
            live_session = _get_live_session(request)
            account_id = live_session.account_id if live_session else None
            scans = get_scans(engine=db_engine, account_id=account_id)
        else:
            scans = get_scans(engine=db_engine)
        if not scans:
            raise HTTPException(status_code=404, detail="No scans available for report generation")
        latest_scan = max(scans, key=lambda s: s.timestamp)
        scan_id = latest_scan.id
    try:
        report_html = get_compliance_report(
            scan_id,
            report_format="html",
            engine=db_engine,
        )
        return HTMLResponse(
            content=report_html,
            headers={
                "Content-Disposition": f'attachment; filename="compliance_report_{scan_id}.html"'
            },
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/reports/{scan_id}/pdf")
def get_report_pdf_endpoint(
    scan_id: str,
    request: Request,
    mode: str = "demo",
) -> Response:
    db_engine = _resolve_engine(request, mode)
    if scan_id == "latest":
        if mode.lower() in ("live", "real"):
            live_session = _get_live_session(request)
            account_id = live_session.account_id if live_session else None
            scans = get_scans(engine=db_engine, account_id=account_id)
        else:
            scans = get_scans(engine=db_engine)
        if not scans:
            raise HTTPException(status_code=404, detail="No scans available for report generation")
        latest_scan = max(scans, key=lambda s: s.timestamp)
        scan_id = latest_scan.id
    try:
        report_pdf = get_compliance_report(
            scan_id,
            report_format="pdf",
            engine=db_engine,
        )
        return Response(
            content=report_pdf,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="compliance_report_{scan_id}.pdf"'
            },
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/compliance/{scan_id}", response_model=CISComplianceResponse)
def get_compliance_endpoint(
    scan_id: str,
    request: Request,
    mode: str = "demo",
) -> CISComplianceResponse:
    db_engine = _resolve_engine(request, mode)
    if scan_id == "latest":
        if mode.lower() in ("live", "real"):
            live_session = _get_live_session(request)
            account_id = live_session.account_id if live_session else None
            scans = get_scans(engine=db_engine, account_id=account_id)
        else:
            scans = get_scans(engine=db_engine)
        if not scans:
            return CISComplianceResponse(
                compliance_rate=100.0,
                total_controls=0,
                passed_controls=0,
                failed_controls=0,
                controls=[],
            )
        latest_scan = max(scans, key=lambda s: s.timestamp)
        scan_id = latest_scan.id
    try:
        data = build_compliance_report_data(scan_id, engine=db_engine)
        return CISComplianceResponse(
            compliance_rate=data.compliance_rate,
            total_controls=data.total_controls,
            passed_controls=data.passed_controls,
            failed_controls=data.failed_controls,
            controls=[
                CISControlItem(
                    cis_id=c.cis_id,
                    title=c.title,
                    category=c.category,
                    severity=c.severity,
                    status=c.status,
                    failing_resources=c.failing_resources,
                    remediation=c.remediation,
                )
                for c in data.controls
            ],
        )
    except Exception as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/settings", response_model=SettingsResponse)
def get_settings_endpoint(
    request: Request,
    mode: str = "demo",
) -> SettingsResponse:
    db_engine = _resolve_engine(request, mode)
    if mode.lower() in ("live", "real"):
        live_session = _get_live_session(request)
        account_id = live_session.account_id if live_session else None
        scans = get_scans(engine=db_engine, account_id=account_id)
        settings_dict = live_session.settings if live_session else {
            "auto_scan_interval": "off",
            "slack_webhook": "",
            "telegram_webhook": "",
        }
    else:
        scans = get_scans(engine=db_engine)
        settings_dict = _demo_settings

    last_scanned = None
    if scans:
        latest = max(scans, key=lambda s: s.timestamp)
        last_scanned = latest.timestamp.isoformat()

    return SettingsResponse(
        auto_scan_interval=settings_dict.get("auto_scan_interval", "off"),
        slack_webhook=settings_dict.get("slack_webhook", ""),
        telegram_webhook=settings_dict.get("telegram_webhook", ""),
        last_scanned=last_scanned,
    )


@router.post("/settings", response_model=SettingsResponse)
def update_settings_endpoint(
    payload: SettingsPayload,
    request: Request,
    mode: str = "demo",
) -> SettingsResponse:
    db_engine = _resolve_engine(request, mode)
    if mode.lower() in ("live", "real"):
        live_session = _get_live_session(request)
        if not live_session:
            raise HTTPException(status_code=401, detail="No active live session to update settings.")
        settings_dict = live_session.settings
    else:
        settings_dict = _demo_settings

    if payload.auto_scan_interval is not None:
        settings_dict["auto_scan_interval"] = payload.auto_scan_interval.lower()
        update_scheduler_interval(
            payload.auto_scan_interval,
            engine=db_engine,
        )

    if payload.slack_webhook is not None:
        settings_dict["slack_webhook"] = payload.slack_webhook.strip()

    if payload.telegram_webhook is not None:
        settings_dict["telegram_webhook"] = payload.telegram_webhook.strip()

    scans = get_scans(engine=db_engine)
    last_scanned = max(scans, key=lambda s: s.timestamp).timestamp.isoformat() if scans else None

    return SettingsResponse(
        auto_scan_interval=settings_dict.get("auto_scan_interval", "off"),
        slack_webhook=settings_dict.get("slack_webhook", ""),
        telegram_webhook=settings_dict.get("telegram_webhook", ""),
        last_scanned=last_scanned,
    )

