from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any
import uuid
from sqlalchemy import Engine

from cspm.db.service import get_engine, get_findings, get_scans, save_scan
from cspm.models import Finding, Resource
from cspm.scoring.posture import calculate_posture_score

if TYPE_CHECKING:
    from cspm.engine.rule import Rule, RuleEngine


class RescanResult(list):
    """List of all findings from rescan with convenient summary attributes."""

    def __init__(
        self,
        findings: list[Finding],
        score: float = 0.0,
        scan_id: str = "",
        fixed: list[Finding] | None = None,
        still_open: list[Finding] | None = None,
        new: list[Finding] | None = None,
    ) -> None:
        super().__init__(findings)
        self.score: float = score
        self.scan_id: str = scan_id
        self.fixed: list[Finding] = fixed if fixed is not None else [f for f in findings if f.status == "FIXED"]
        self.still_open: list[Finding] = still_open if still_open is not None else [f for f in findings if f.status == "STILL_OPEN"]
        self.new: list[Finding] = new if new is not None else [f for f in findings if f.status in {"OPEN", "FAIL", "NEW"}]
        self.findings: list[Finding] = findings


def rescan(
    current_resources: list[Resource] | None = None,
    previous_findings: list[Finding] | None = None,
    previous_scan_id: str | None = None,
    current_findings: list[Finding] | None = None,
    rules: list["Rule"] | None = None,
    rules_dir: str | Path | None = None,
    rule_engine: "RuleEngine | None" = None,
    scan_id: str | None = None,
    db_path: str | Path | None = None,
    engine: Engine | None = None,
    save: bool = False,
) -> RescanResult:
    eng = engine or (get_engine(db_path) if db_path else None)

    # 1. Resolve previous findings
    prev_list: list[Finding] = []
    if previous_findings is not None:
        prev_list = previous_findings
    elif previous_scan_id is not None and eng is not None:
        prev_list = get_findings(previous_scan_id, engine=eng)
    elif eng is not None:
        scans = get_scans(engine=eng)
        if scans:
            prev_list = get_findings(scans[0].id, engine=eng)

    # 2. Resolve current findings
    curr_list: list[Finding] = []
    used_rules: list[Any] = rules or []
    if current_findings is not None:
        curr_list = [f.model_copy() for f in current_findings]
    elif current_resources is not None:
        from cspm.engine.rule import RuleEngine

        if rule_engine is not None:
            active_engine = rule_engine
            used_rules = rule_engine.rules
        elif rules is not None:
            active_engine = RuleEngine(rules)
            used_rules = rules
        else:
            default_rules_dir = Path(rules_dir) if rules_dir else Path(__file__).resolve().parent.parent.parent / "rules" / "aws"
            active_engine = RuleEngine.from_directory(default_rules_dir)
            used_rules = active_engine.rules
        curr_list = active_engine.evaluate(current_resources)

    # 3. Mark findings as fixed / still open / open
    prev_map: dict[tuple[str, str], Finding] = {
        (f.rule_id, f.resource_id): f for f in prev_list
    }
    curr_map: dict[tuple[str, str], Finding] = {
        (f.rule_id, f.resource_id): f for f in curr_list
    }

    result_findings: list[Finding] = []
    still_open_list: list[Finding] = []
    new_list: list[Finding] = []
    fixed_list: list[Finding] = []

    for key, finding in curr_map.items():
        if key in prev_map and prev_map[key].status.upper() not in {"FIXED", "RESOLVED"}:
            finding.status = "STILL_OPEN"
            still_open_list.append(finding)
        else:
            finding.status = "OPEN"
            new_list.append(finding)
        result_findings.append(finding)

    for key, prev_finding in prev_map.items():
        if prev_finding.status.upper() in {"FIXED", "RESOLVED"}:
            continue
        if key not in curr_map:
            fixed_copy = prev_finding.model_copy()
            fixed_copy.status = "FIXED"
            fixed_copy.risk_score = 0.0
            fixed_copy.timestamp = datetime.now(timezone.utc)
            fixed_list.append(fixed_copy)
            result_findings.append(fixed_copy)

    # 4. Posture score
    score = calculate_posture_score(
        result_findings,
        resources=current_resources,
        rules=used_rules if used_rules else None,
    )

    actual_scan_id = scan_id or str(uuid.uuid4())

    # 5. Save if requested
    if save and eng is not None:
        save_scan(
            scan_id=actual_scan_id,
            score=score.score,
            passed_checks=score.passed_checks,
            total_checks=score.total_checks,
            resources=current_resources or [],
            findings=result_findings,
            engine=eng,
        )

    return RescanResult(
        findings=result_findings,
        score=score,
        scan_id=actual_scan_id,
        fixed=fixed_list,
        still_open=still_open_list,
        new=new_list,
    )
