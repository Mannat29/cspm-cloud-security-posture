from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any
import uuid

from sqlalchemy import Engine, create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from cspm.db.schema import Base, FindingTable, ResourceTable, ScanTable
from cspm.models import Finding, Resource, Scan

DEFAULT_DB_URL: str = os.environ.get("CSPM_DB_URL", "sqlite:///cspm.db")


def get_default_db_url() -> str:
    if os.environ.get("CSPM_DB_URL"):
        return os.environ["CSPM_DB_URL"]
    flag = os.environ.get("CSPM_FIXTURE_MODE", os.environ.get("FIXTURE_MODE", "")).lower()
    if flag in ("0", "false", "no", "off"):
        return "sqlite:///cspm_real.db"
    return "sqlite:///cspm.db"


def get_db_url_for_mode(mode: str = "demo") -> str:
    if str(mode).lower() in ("live", "real"):
        return os.environ.get("CSPM_REAL_DB_URL", "sqlite:///cspm_real.db")
    return os.environ.get("CSPM_DEMO_DB_URL", "sqlite:///cspm.db")


def get_engine_for_mode(mode: str = "demo") -> Engine:
    url = get_db_url_for_mode(mode)
    return get_engine(url)


def get_engine(db_path: str | Path | None = None) -> Engine:
    if db_path is None:
        url = get_default_db_url()
    else:
        db_str = str(db_path)
        if db_str == ":memory:":
            url = "sqlite:///:memory:"
        elif db_str.startswith("sqlite://"):
            url = db_str
        else:
            resolved_path = Path(db_str).resolve()
            url = f"sqlite:///{resolved_path}"

    if ":memory:" in url:
        return create_engine(
            url,
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
    return create_engine(url)


def init_db(engine: Engine) -> None:
    Base.metadata.create_all(engine)
    try:
        from sqlalchemy import text
        with engine.begin() as conn:
            existing_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(findings)")).fetchall()}
            if existing_cols:
                cols_to_add = {
                    "resource_type": "TEXT",
                    "resource_name": "TEXT",
                    "region": "TEXT",
                    "plain_title": "TEXT",
                    "what_is_wrong": "TEXT",
                    "why_it_matters": "TEXT",
                    "fix_steps": "JSON",
                }
                for col_name, col_type in cols_to_add.items():
                    if col_name not in existing_cols:
                        conn.execute(text(f"ALTER TABLE findings ADD COLUMN {col_name} {col_type}"))

            scan_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(scans)")).fetchall()}
            if scan_cols:
                if "account_id" not in scan_cols:
                    conn.execute(text("ALTER TABLE scans ADD COLUMN account_id TEXT"))
                if "passed_checks" not in scan_cols:
                    conn.execute(text("ALTER TABLE scans ADD COLUMN passed_checks INTEGER DEFAULT 0"))
                if "total_checks" not in scan_cols:
                    conn.execute(text("ALTER TABLE scans ADD COLUMN total_checks INTEGER DEFAULT 0"))
                if "provider" not in scan_cols:
                    conn.execute(text("ALTER TABLE scans ADD COLUMN provider TEXT DEFAULT 'aws'"))
                if "source" not in scan_cols:
                    conn.execute(text("ALTER TABLE scans ADD COLUMN source TEXT DEFAULT 'demo'"))
                if "stage" not in scan_cols:
                    conn.execute(text("ALTER TABLE scans ADD COLUMN stage INTEGER DEFAULT 0"))

                try:
                    conn.execute(text("""
                        UPDATE scans SET provider = 'azure'
                        WHERE (provider IS NULL OR provider = '' OR provider = 'aws')
                          AND id IN (
                              SELECT scan_id FROM resources WHERE id LIKE '/subscriptions/%'
                              UNION
                              SELECT scan_id FROM findings WHERE resource_id LIKE '/subscriptions/%'
                          )
                    """))
                except Exception:
                    pass

                try:
                    conn.execute(text("""
                        UPDATE scans SET provider = 'aws'
                        WHERE provider IS NULL OR provider = ''
                    """))
                except Exception:
                    pass

                try:
                    conn.execute(text("""
                        UPDATE scans SET source = 'live'
                        WHERE (source IS NULL OR source = '') AND account_id IS NOT NULL AND account_id != ''
                    """))
                except Exception:
                    pass

                try:
                    conn.execute(text("""
                        UPDATE scans SET source = 'demo'
                        WHERE source IS NULL OR source = ''
                    """))
                except Exception:
                    pass

                try:
                    conn.execute(text("""
                        UPDATE scans SET stage = 0
                        WHERE stage IS NULL
                    """))
                except Exception:
                    pass
    except Exception:
        pass


def save_scan(
    *args: Any,
    scan_id: str | None = None,
    account_id: str | None = None,
    timestamp: datetime | None = None,
    score: float | None = None,
    passed_checks: int | None = None,
    total_checks: int | None = None,
    resources: list[Resource | dict[str, Any]] | None = None,
    findings: list[Finding | dict[str, Any]] | None = None,
    provider: str | None = None,
    source: str | None = None,
    stage: int | None = None,
    db_path: str | Path | None = None,
    engine: Engine | None = None,
) -> str:
    for arg in args:
        if isinstance(arg, str) and scan_id is None:
            scan_id = arg
        elif isinstance(arg, datetime) and timestamp is None:
            timestamp = arg
        elif isinstance(arg, (int, float)) and not isinstance(arg, bool) and score is None:
            score = float(arg)
        elif isinstance(arg, list):
            if resources is None:
                resources = arg
            elif findings is None:
                findings = arg

    actual_scan_id: str = scan_id or str(uuid.uuid4())
    actual_account_id: str = account_id or ""
    actual_timestamp: datetime = timestamp or datetime.now(timezone.utc)
    actual_score: float = float(score if score is not None else 0.0)
    actual_resources: list[Resource | dict[str, Any]] = resources or []
    actual_findings: list[Finding | dict[str, Any]] = findings or []
    actual_provider: str = (provider or "").lower() or "aws"
    actual_source: str = (source or "").lower() or ("live" if actual_account_id else "demo")
    actual_stage: int = int(stage) if stage is not None else 0

    eng = engine or get_engine(db_path)
    init_db(eng)

    with Session(eng) as session:
        existing = session.get(ScanTable, actual_scan_id)
        if existing:
            existing.timestamp = actual_timestamp
            existing.score = actual_score
            if passed_checks is not None:
                existing.passed_checks = passed_checks
            if total_checks is not None:
                existing.total_checks = total_checks
            if actual_account_id:
                existing.account_id = actual_account_id
            if provider is not None:
                existing.provider = actual_provider
            if source is not None:
                existing.source = actual_source
            if stage is not None:
                existing.stage = actual_stage
            session.query(ResourceTable).filter(ResourceTable.scan_id == actual_scan_id).delete()
            session.query(FindingTable).filter(FindingTable.scan_id == actual_scan_id).delete()
        else:
            session.add(
                ScanTable(
                    id=actual_scan_id,
                    account_id=actual_account_id,
                    timestamp=actual_timestamp,
                    score=actual_score,
                    passed_checks=passed_checks or 0,
                    total_checks=total_checks or 0,
                    provider=actual_provider,
                    source=actual_source,
                    stage=actual_stage,
                )
            )

        for item in actual_resources:
            r = Resource(**item) if isinstance(item, dict) else item
            session.add(
                ResourceTable(
                    id=r.id,
                    scan_id=actual_scan_id,
                    provider=r.provider,
                    type=r.type,
                    name=r.name,
                    region=r.region,
                    config=r.config,
                    tags=r.tags,
                )
            )

        for item in actual_findings:
            f = Finding(**item) if isinstance(item, dict) else item
            session.add(
                FindingTable(
                    scan_id=actual_scan_id,
                    rule_id=f.rule_id,
                    resource_id=f.resource_id,
                    severity=f.severity,
                    cis_id=f.cis_id,
                    title=f.title,
                    remediation=f.remediation,
                    status=f.status,
                    risk_score=getattr(f, "risk_score", 0.0),
                    category=getattr(f, "category", ""),
                    provider=getattr(f, "provider", "aws") or "aws",
                    aws_cli_fix=getattr(f, "aws_cli_fix", ""),
                    azure_cli_fix=getattr(f, "azure_cli_fix", ""),
                    terraform_fix=getattr(f, "terraform_fix", ""),
                    resource_type=getattr(f, "resource_type", "") or "",
                    resource_name=getattr(f, "resource_name", "") or "",
                    region=getattr(f, "region", "") or "",
                    plain_title=getattr(f, "plain_title", "") or "",
                    what_is_wrong=getattr(f, "what_is_wrong", "") or "",
                    why_it_matters=getattr(f, "why_it_matters", "") or "",
                    fix_steps=getattr(f, "fix_steps", "") or "",
                    timestamp=getattr(f, "timestamp", actual_timestamp),
                )
            )

        session.commit()

    return actual_scan_id


def get_scans(
    db_path: str | Path | None = None,
    *,
    account_id: str | None = None,
    provider: str | None = None,
    source: str | None = None,
    engine: Engine | None = None,
) -> list[Scan]:
    eng = engine or get_engine(db_path)
    init_db(eng)
    with Session(eng) as session:
        stmt = select(ScanTable)
        if account_id:
            stmt = stmt.where(ScanTable.account_id == account_id)
        if provider:
            stmt = stmt.where(ScanTable.provider == provider.lower())
        if source:
            stmt = stmt.where(ScanTable.source == source.lower())
        stmt = stmt.order_by(ScanTable.timestamp.desc())
        records = session.scalars(stmt).all()
        return [
            Scan(
                id=record.id,
                account_id=record.account_id,
                timestamp=record.timestamp,
                score=record.score,
                passed_checks=getattr(record, "passed_checks", 0) or 0,
                total_checks=getattr(record, "total_checks", 0) or 0,
                provider=getattr(record, "provider", "aws") or "aws",
                source=getattr(record, "source", "demo") or "demo",
                stage=getattr(record, "stage", 0) or 0,
            )
            for record in records
        ]


def delete_account_scans(account_id: str, *, engine: Engine | None = None) -> int:
    if not account_id:
        return 0
    eng = engine or get_engine()
    init_db(eng)
    with Session(eng) as session:
        scans = session.scalars(select(ScanTable).where(ScanTable.account_id == account_id)).all()
        count = len(scans)
        for s in scans:
            session.delete(s)
        session.commit()
        return count


def get_findings(
    scan_id: str,
    db_path: str | Path | None = None,
    *,
    engine: Engine | None = None,
) -> list[Finding]:
    eng = engine or get_engine(db_path)
    init_db(eng)
    with Session(eng) as session:
        stmt = (
            select(FindingTable)
            .where(FindingTable.scan_id == scan_id)
            .order_by(FindingTable.id.asc())
        )
        records = session.scalars(stmt).all()
        return [
            Finding(
                rule_id=record.rule_id,
                resource_id=record.resource_id,
                severity=record.severity,
                cis_id=record.cis_id,
                title=record.title,
                remediation=record.remediation,
                status=record.status,
                risk_score=record.risk_score,
                category=record.category,
                provider=getattr(record, "provider", "aws") or "aws",
                aws_cli_fix=record.aws_cli_fix,
                azure_cli_fix=getattr(record, "azure_cli_fix", ""),
                terraform_fix=record.terraform_fix,
                resource_type=getattr(record, "resource_type", "") or "",
                resource_name=getattr(record, "resource_name", "") or "",
                region=getattr(record, "region", "") or "",
                plain_title=getattr(record, "plain_title", "") or "",
                what_is_wrong=getattr(record, "what_is_wrong", "") or "",
                why_it_matters=getattr(record, "why_it_matters", "") or "",
                fix_steps=getattr(record, "fix_steps", "") or "",
                timestamp=record.timestamp,
            )
            for record in records
        ]


def get_resources(
    scan_id: str,
    db_path: str | Path | None = None,
    *,
    engine: Engine | None = None,
) -> list[Resource]:
    eng = engine or get_engine(db_path)
    init_db(eng)
    with Session(eng) as session:
        stmt = (
            select(ResourceTable)
            .where(ResourceTable.scan_id == scan_id)
            .order_by(ResourceTable.pk.asc())
        )
        records = session.scalars(stmt).all()
        return [
            Resource(
                id=record.id,
                provider=record.provider,
                type=record.type,
                name=record.name,
                region=record.region,
                config=record.config,
                tags=record.tags,
            )
            for record in records
        ]
