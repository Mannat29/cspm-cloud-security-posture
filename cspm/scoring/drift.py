from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Engine

from cspm.db.service import get_engine, get_findings, get_scans
from cspm.models import Finding, Scan


class FindingChange(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="allow")

    rule_id: str
    resource_id: str
    field_changes: dict[str, dict[str, Any]] = Field(default_factory=dict)
    old_finding: Finding
    new_finding: Finding
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def finding(self) -> Finding:
        return self.new_finding

    @property
    def old_status(self) -> str:
        return self.old_finding.status

    @property
    def new_status(self) -> str:
        return self.new_finding.status

    @property
    def old_severity(self) -> str:
        return self.old_finding.severity

    @property
    def new_severity(self) -> str:
        return self.new_finding.severity

    @property
    def old_risk_score(self) -> float:
        return getattr(self.old_finding, "risk_score", 0.0)

    @property
    def new_risk_score(self) -> float:
        return getattr(self.new_finding, "risk_score", 0.0)

    def __getitem__(self, item: str) -> Any:
        return getattr(self, item)


class DriftReport(BaseModel):
    model_config = ConfigDict(from_attributes=True, extra="allow")

    baseline_scan_id: str | None = None
    current_scan_id: str | None = None
    baseline_timestamp: datetime | None = None
    current_timestamp: datetime | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    new: list[Finding] = Field(default_factory=list)
    resolved: list[Finding] = Field(default_factory=list)
    changed: list[FindingChange] = Field(default_factory=list)

    def __getitem__(self, item: str) -> Any:
        return getattr(self, item)


def _resolve_scan_data(
    scan_input: str | Scan | list[Finding],
    db_path: str | Path | None = None,
    engine: Engine | None = None,
) -> tuple[str | None, datetime | None, list[Finding]]:
    if isinstance(scan_input, str):
        eng = engine or get_engine(db_path)
        scans = get_scans(engine=eng)
        match = next((s for s in scans if s.id == scan_input), None)
        ts = match.timestamp if match else datetime.now(timezone.utc)
        findings = get_findings(scan_input, engine=eng)
        return scan_input, ts, findings

    if isinstance(scan_input, Scan):
        eng = engine or get_engine(db_path)
        findings = get_findings(scan_input.id, engine=eng)
        return scan_input.id, scan_input.timestamp, findings

    if isinstance(scan_input, list):
        ts = None
        if scan_input and hasattr(scan_input[0], "timestamp"):
            ts = getattr(scan_input[0], "timestamp")
        return None, ts or datetime.now(timezone.utc), scan_input

    return None, datetime.now(timezone.utc), []


def detect_drift(
    scan_a: str | Scan | list[Finding],
    scan_b: str | Scan | list[Finding],
    db_path: str | Path | None = None,
    engine: Engine | None = None,
) -> DriftReport:
    id_a, ts_a, findings_a = _resolve_scan_data(scan_a, db_path=db_path, engine=engine)
    id_b, ts_b, findings_b = _resolve_scan_data(scan_b, db_path=db_path, engine=engine)

    a_map: dict[tuple[str, str], Finding] = {
        (f.rule_id, f.resource_id): f for f in findings_a
    }
    b_map: dict[tuple[str, str], Finding] = {
        (f.rule_id, f.resource_id): f for f in findings_b
    }

    new_findings: list[Finding] = []
    resolved_findings: list[Finding] = []
    changed_findings: list[FindingChange] = []

    # Check for resolved findings (active in A, but not active in B)
    for key, finding_a in a_map.items():
        if finding_a.status.upper() in {"FIXED", "RESOLVED"}:
            continue

        if key not in b_map or b_map[key].status.upper() in {"FIXED", "RESOLVED"}:
            resolved_copy = finding_a.model_copy()
            resolved_copy.status = "FIXED"
            resolved_copy.timestamp = ts_b or datetime.now(timezone.utc)
            resolved_findings.append(resolved_copy)

    # Check for new and changed findings
    for key, finding_b in b_map.items():
        if finding_b.status.upper() in {"FIXED", "RESOLVED"}:
            continue

        if key not in a_map or a_map[key].status.upper() in {"FIXED", "RESOLVED"}:
            new_findings.append(finding_b)
        else:
            finding_a = a_map[key]
            changes: dict[str, dict[str, Any]] = {}
            for field in ("severity", "status", "risk_score", "title", "remediation"):
                val_a = getattr(finding_a, field, None)
                val_b = getattr(finding_b, field, None)
                if val_a != val_b:
                    changes[field] = {"old": val_a, "new": val_b}

            if changes:
                changed_findings.append(
                    FindingChange(
                        rule_id=key[0],
                        resource_id=key[1],
                        field_changes=changes,
                        old_finding=finding_a,
                        new_finding=finding_b,
                        timestamp=ts_b or datetime.now(timezone.utc),
                    )
                )

    return DriftReport(
        baseline_scan_id=id_a,
        current_scan_id=id_b,
        baseline_timestamp=ts_a,
        current_timestamp=ts_b,
        new=new_findings,
        resolved=resolved_findings,
        changed=changed_findings,
    )
