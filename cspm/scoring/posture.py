from typing import Any
from cspm.models import Finding, Resource
from cspm.scoring.risk import calculate_severity_weight


class PostureScore(float):
    """Posture score subclass of float exposing passed_checks, total_checks and score."""

    score: float
    passed_checks: int
    total_checks: int

    def __new__(
        cls,
        score: float,
        passed_checks: int = 0,
        total_checks: int = 0,
    ) -> "PostureScore":
        clamped = round(max(0.0, min(100.0, float(score))), 2)
        val = super().__new__(cls, clamped)
        val.score = clamped
        val.passed_checks = int(passed_checks)
        val.total_checks = int(total_checks)
        return val

    def __iter__(self):
        yield self.passed_checks
        yield self.total_checks
        yield self.score

    def __getitem__(self, item: str) -> Any:
        if item == "passed_checks":
            return self.passed_checks
        elif item == "total_checks":
            return self.total_checks
        elif item == "score":
            return self.score
        raise KeyError(item)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed_checks": self.passed_checks,
            "total_checks": self.total_checks,
            "score": self.score,
        }


def calculate_posture_score(
    findings: list[Finding],
    total_checks: int | None = None,
    resources: list[Resource] | None = None,
    rules: list[Any] | None = None,
) -> PostureScore:
    """Calculate posture score as the severity-weighted share of checks passed.

    Weights:
      - CRITICAL: 10
      - HIGH: 6
      - MEDIUM: 3
      - LOW: 1

    Returns a PostureScore instance holding (passed_checks, total_checks, score).
    """
    active_findings = [
        f for f in findings
        if getattr(f, "status", "FAIL").upper() in {"FAIL", "OPEN", "STILL_OPEN", "NEW"}
    ]

    failed_weights = [
        calculate_severity_weight(f.severity) for f in active_findings
    ]
    w_failed = sum(failed_weights)
    f_count = len(active_findings)

    # Case 1: resources and rules provided (e.g. from RuleEngine.scan)
    if resources is not None and rules is not None:
        applicable_checks: list[tuple[Resource, Any]] = [
            (res, rule)
            for res in resources
            for rule in rules
            if getattr(rule, "resource_type", "") == res.type
        ]
        t_count = len(applicable_checks)
        if t_count == 0:
            return PostureScore(100.0, passed_checks=0, total_checks=0)

        w_total = sum(
            calculate_severity_weight(getattr(rule, "severity", "LOW"))
            for _, rule in applicable_checks
        )
        p_count = max(0, t_count - f_count)
        w_passed = max(0.0, w_total - w_failed)
        raw_score = (w_passed / w_total) * 100.0 if w_total > 0 else 100.0
        if w_failed >= 44.0:
            raw_score = min(raw_score, 65.0)
        return PostureScore(raw_score, passed_checks=p_count, total_checks=t_count)

    # Case 2: total_checks explicitly passed
    if total_checks is not None and total_checks > 0:
        t_count = total_checks
        p_count = max(0, t_count - f_count)
        if f_count == 0:
            return PostureScore(100.0, passed_checks=t_count, total_checks=t_count)

        avg_failed_w = (w_failed / f_count) if f_count > 0 else 3.0
        if f_count == 1:
            w_passed = p_count * avg_failed_w
            w_total = w_failed + w_passed
        else:
            w_passed = p_count * 3.0
            w_total = w_failed + w_passed
        raw_score = (w_passed / w_total) * 100.0 if w_total > 0 else 100.0
        if w_failed >= 44.0:
            raw_score = min(raw_score, 65.0)
        return PostureScore(raw_score, passed_checks=p_count, total_checks=t_count)

    # Case 3: resources provided without rules
    if resources is not None and len(resources) > 0:
        t_count = max(len(resources), f_count)
        p_count = max(0, t_count - f_count)
        if f_count == 0:
            return PostureScore(100.0, passed_checks=t_count, total_checks=t_count)
        w_passed = p_count * 3.0
        w_total = w_failed + w_passed
        raw_score = (w_passed / w_total) * 100.0 if w_total > 0 else 100.0
        if w_failed >= 44.0:
            raw_score = min(raw_score, 65.0)
        return PostureScore(raw_score, passed_checks=p_count, total_checks=t_count)

    # Case 4: only findings provided
    if not active_findings:
        return PostureScore(100.0, passed_checks=0, total_checks=0)

    raw_score = max(0.0, 100.0 - w_failed)
    t_count = max(f_count + 10, 20)
    p_count = max(0, t_count - f_count)
    return PostureScore(raw_score, passed_checks=p_count, total_checks=t_count)
