from __future__ import annotations

from pathlib import Path
import sys

# Ensure repository root is on sys.path
REPO_ROOT: Path = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cspm.collectors.aws import AWSCollector
from cspm.db.service import get_engine, save_scan
from cspm.engine.loader import load_rules
from cspm.engine.rule import RuleEngine
from cspm.scoring.drift import detect_drift


def run_demo() -> None:
    rules_dir: Path = REPO_ROOT / "rules" / "aws"
    insecure_fixture: Path = REPO_ROOT / "fixtures" / "aws_insecure.json"
    secure_fixture: Path = REPO_ROOT / "fixtures" / "aws_secure.json"

    engine = get_engine()
    rule_engine = RuleEngine.from_directory(rules_dir)

    # 1. Baseline Scan (Insecure)
    collector_insecure = AWSCollector(fixture_path=insecure_fixture)
    resources_insecure = collector_insecure.collect()
    scan_a, findings_a = rule_engine.scan(resources_insecure)
    save_scan(
        scan_id=scan_a.id,
        timestamp=scan_a.timestamp,
        score=scan_a.score,
        resources=resources_insecure,
        findings=findings_a,
        engine=engine,
    )
    print(f"[*] Scan 1 (Insecure) ID: {scan_a.id}")
    print(f"    Posture Score: {scan_a.score:.1f}/100")
    print(f"    Findings Count: {len(findings_a)}")

    # 2. Remediated Scan (Secure)
    collector_secure = AWSCollector(fixture_path=secure_fixture)
    resources_secure = collector_secure.collect()
    scan_b, findings_b = rule_engine.scan(resources_secure)
    save_scan(
        scan_id=scan_b.id,
        timestamp=scan_b.timestamp,
        score=scan_b.score,
        resources=resources_secure,
        findings=findings_b,
        engine=engine,
    )
    print(f"[*] Scan 2 (Remediated) ID: {scan_b.id}")
    print(f"    Posture Score: {scan_b.score:.1f}/100")
    print(f"    Findings Count: {len(findings_b)}")

    # 3. Drift Analysis
    drift = detect_drift(scan_a.id, scan_b.id, engine=engine)
    print(f"[*] Drift Summary ({scan_a.id[:8]} -> {scan_b.id[:8]}):")
    print(f"    Resolved Findings: {len(drift.resolved)}")
    print(f"    New Findings:      {len(drift.new)}")
    print(f"    Changed Findings:  {len(drift.changed)}")


if __name__ == "__main__":
    run_demo()
