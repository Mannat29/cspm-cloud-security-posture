import os
from pathlib import Path
from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import Engine

from cspm.alerts.service import check_and_notify_scan
from cspm.collectors.aws import AWSCollector
from cspm.db.service import get_engine, save_scan
from cspm.engine.rule import RuleEngine

_scheduler: BackgroundScheduler | None = None


def run_scheduled_scan(
    fixture_path: str | Path | None = None,
    engine: Engine | None = None,
    rules_dir: str | Path | None = None,
) -> str:
    db_engine = engine or get_engine()
    collector = AWSCollector(fixture_path=fixture_path)
    resources = collector.collect()
    default_rules_dir = (
        Path(rules_dir)
        if rules_dir
        else Path(__file__).resolve().parent.parent.parent / "rules" / "aws"
    )
    rule_engine = RuleEngine.from_directory(default_rules_dir)
    scan, findings = rule_engine.scan(resources)
    scan_id = save_scan(
        scan_id=scan.id,
        timestamp=scan.timestamp,
        score=scan.score,
        resources=resources,
        findings=findings,
        engine=db_engine,
    )
    try:
        check_and_notify_scan(scan_id, engine=db_engine)
    except Exception:
        pass
    return scan_id


def get_scheduler() -> BackgroundScheduler:
    global _scheduler
    if _scheduler is None:
        _scheduler = BackgroundScheduler()
    return _scheduler


def configure_scheduler(
    scheduler: BackgroundScheduler | None = None,
    interval_hours: int = 24,
    fixture_path: str | Path | None = None,
    engine: Engine | None = None,
) -> BackgroundScheduler:
    sched = scheduler or get_scheduler()
    if not sched.get_job("scheduled_scan"):
        sched.add_job(
            run_scheduled_scan,
            "interval",
            hours=interval_hours,
            id="scheduled_scan",
            replace_existing=True,
            args=[fixture_path, engine],
        )
    return sched


def update_scheduler_interval(
    interval: str,
    fixture_path: str | Path | None = None,
    engine: Engine | None = None,
) -> None:
    sched = get_scheduler()
    if not sched.running:
        try:
            sched.start()
        except Exception:
            pass
    if interval.lower() == "off":
        if sched.get_job("scheduled_scan"):
            sched.remove_job("scheduled_scan")
        return

    hours_map = {"1h": 1, "6h": 6, "24h": 24}
    hours = hours_map.get(interval.lower(), 24)
    sched.add_job(
        run_scheduled_scan,
        "interval",
        hours=hours,
        id="scheduled_scan",
        replace_existing=True,
        args=[fixture_path, engine],
    )

