"""Hosted entrypoint for CSPM FastAPI + static dashboard."""
from __future__ import annotations

import os
from pathlib import Path
import sys

ROOT: Path = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.chdir(ROOT)


def _configure_environment() -> None:
    os.environ.setdefault("CSPM_FIXTURE_MODE", "true")
    os.environ.setdefault("CSPM_ENABLE_SCHEDULER", "false")
    data_dir = os.environ.get("DATA_DIR")
    if data_dir:
        data_path = Path(data_dir)
        data_path.mkdir(parents=True, exist_ok=True)
        demo_db_url = f"sqlite:///{(data_path / 'cspm.db').as_posix()}"
        real_db_url = f"sqlite:///{(data_path / 'cspm_real.db').as_posix()}"
        os.environ.setdefault("CSPM_DB_URL", demo_db_url)
        os.environ.setdefault("CSPM_DEMO_DB_URL", demo_db_url)
        os.environ.setdefault("CSPM_REAL_DB_URL", real_db_url)


_configure_environment()

from fastapi.staticfiles import StaticFiles  # noqa: E402
import uvicorn  # noqa: E402

from cspm.api.app import app  # noqa: E402
from cspm.collectors.aws import AWSCollector  # noqa: E402
from cspm.collectors.azure import AzureCollector  # noqa: E402
from cspm.db.service import get_engine_for_mode, get_scans, save_scan  # noqa: E402
from cspm.engine.rule import RuleEngine  # noqa: E402


def _seed_provider(provider: str, fixture_names: list[str]) -> None:
    demo_engine = get_engine_for_mode("demo")
    if get_scans(engine=demo_engine, provider=provider):
        return
    rules_dir = ROOT / "rules" / provider
    if not rules_dir.exists():
        return
    rule_engine = RuleEngine.from_directory(rules_dir)
    for idx, fixture_name in enumerate(fixture_names):
        fixture_path = ROOT / "fixtures" / fixture_name
        if not fixture_path.exists():
            continue
        collector = (
            AzureCollector(fixture_path=fixture_path)
            if provider == "azure"
            else AWSCollector(fixture_path=fixture_path)
        )
        resources = collector.collect()
        scan, findings = rule_engine.scan(resources)
        save_scan(
            scan_id=scan.id,
            timestamp=scan.timestamp,
            score=scan.score,
            passed_checks=scan.passed_checks,
            total_checks=scan.total_checks,
            resources=resources,
            findings=findings,
            provider=provider,
            source="demo",
            stage=idx,
            engine=demo_engine,
        )


def seed_demo_data() -> None:
    _seed_provider("aws", ["aws_insecure.json", "aws_secure.json"])
    _seed_provider("azure", ["azure_insecure.json", "azure_secure.json"])


def mount_website() -> None:
    site = ROOT / "website"
    if site.exists():
        existing = {getattr(r, "name", None) for r in app.routes}
        if "site" not in existing:
            app.mount("/site", StaticFiles(directory=site, html=True), name="site")
        if "root" not in existing:
            app.mount("/", StaticFiles(directory=site, html=True), name="root")


mount_website()
seed_demo_data()


def main() -> None:
    port = int(os.environ.get("PORT", "8000"))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="warning")


if __name__ == "__main__":
    main()
