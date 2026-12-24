from datetime import datetime, timezone
import html
from io import BytesIO
from pathlib import Path
from typing import Any
from pydantic import BaseModel, ConfigDict, Field
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import Engine

from cspm.db.service import get_engine, get_findings, get_resources, get_scans
from cspm.engine.loader import load_rules
from cspm.models import Finding, Scan


class CISControlStatus(BaseModel):
    model_config = ConfigDict(extra="allow")

    cis_id: str
    title: str
    category: str = ""
    severity: str = "MEDIUM"
    status: str
    failing_resources: list[str] = Field(default_factory=list)
    remediation: str = ""


class TrendPoint(BaseModel):
    model_config = ConfigDict(extra="allow")

    scan_id: str
    timestamp: datetime
    score: float
    delta: float = 0.0


class ComplianceReportData(BaseModel):
    model_config = ConfigDict(extra="allow")

    scan_id: str
    timestamp: datetime
    provider: str
    score: float
    total_controls: int
    passed_controls: int
    failed_controls: int
    compliance_rate: float
    controls: list[CISControlStatus] = Field(default_factory=list)
    top_risks: list[dict[str, Any]] = Field(default_factory=list)
    trend: list[TrendPoint] = Field(default_factory=list)


def _parse_cis_key(cis_id: str) -> list[int | str]:
    parts: list[int | str] = []
    for p in cis_id.split("."):
        parts.append(int(p) if p.isdigit() else p)
    return parts


def build_compliance_report_data(
    scan_id: str,
    engine: Engine | None = None,
    rules_dir: Path | None = None,
) -> ComplianceReportData:
    eng: Engine = engine or get_engine()
    scans: list[Scan] = get_scans(engine=eng)
    scan_match: Scan | None = next((s for s in scans if s.id == scan_id), None)
    if not scan_match:
        raise ValueError(f"Scan '{scan_id}' not found")

    findings: list[Finding] = get_findings(scan_id, engine=eng)
    resources = get_resources(scan_id, engine=eng)

    provider: str = "aws"
    if any(r.provider.lower() == "azure" for r in resources) or any(
        getattr(f, "provider", "aws").lower() == "azure" for f in findings
    ):
        provider = "azure"

    if rules_dir is None:
        base_rules_dir = Path(__file__).resolve().parent.parent.parent / "rules"
        provider_rules_dir = base_rules_dir / provider
        rules_path = provider_rules_dir if provider_rules_dir.is_dir() else base_rules_dir
    else:
        rules_path = rules_dir

    rules = load_rules(rules_path)

    active_findings: list[Finding] = [
        f for f in findings if f.status.upper() in {"FAIL", "OPEN", "STILL_OPEN", "NEW"}
    ]

    findings_by_cis: dict[str, list[Finding]] = {}
    for f in active_findings:
        findings_by_cis.setdefault(f.cis_id, []).append(f)

    findings_by_rule: dict[str, list[Finding]] = {}
    for f in active_findings:
        findings_by_rule.setdefault(f.rule_id, []).append(f)

    seen_cis_ids: set[str] = set()
    controls_list: list[CISControlStatus] = []

    for rule in rules:
        cis_id: str = rule.cis_id
        seen_cis_ids.add(cis_id)
        matched: list[Finding] = findings_by_rule.get(rule.id, []) or findings_by_cis.get(cis_id, [])
        if matched:
            st = "FAIL"
            f_res = sorted({f.resource_id for f in matched})
            rem = matched[0].remediation or rule.remediation_text
        else:
            st = "PASS"
            f_res = []
            rem = rule.remediation_text

        controls_list.append(
            CISControlStatus(
                cis_id=cis_id,
                title=rule.title,
                category=rule.category,
                severity=rule.severity,
                status=st,
                failing_resources=f_res,
                remediation=rem,
            )
        )

    for f in active_findings:
        if f.cis_id not in seen_cis_ids:
            seen_cis_ids.add(f.cis_id)
            controls_list.append(
                CISControlStatus(
                    cis_id=f.cis_id,
                    title=f.title,
                    category=getattr(f, "category", ""),
                    severity=f.severity,
                    status="FAIL",
                    failing_resources=[f.resource_id],
                    remediation=f.remediation,
                )
            )

    controls_list.sort(key=lambda c: _parse_cis_key(c.cis_id))

    passed_cnt = sum(1 for c in controls_list if c.status == "PASS")
    failed_cnt = sum(1 for c in controls_list if c.status == "FAIL")
    total_cnt = len(controls_list)
    comp_rate = round((passed_cnt / total_cnt * 100.0), 2) if total_cnt > 0 else 100.0

    sev_weight = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    sorted_risks = sorted(
        active_findings,
        key=lambda f: (
            getattr(f, "risk_score", 0.0),
            sev_weight.get(f.severity.upper(), 0),
        ),
        reverse=True,
    )
    top_risks = [
        {
            "rule_id": f.rule_id,
            "cis_id": f.cis_id,
            "title": f.title,
            "severity": f.severity,
            "resource_id": f.resource_id,
            "risk_score": getattr(f, "risk_score", 0.0),
            "remediation": f.remediation,
        }
        for f in sorted_risks[:10]
    ]

    chronological_scans = sorted(scans, key=lambda s: s.timestamp)
    trend: list[TrendPoint] = []
    prev_score: float | None = None
    for s in chronological_scans:
        delta = round(s.score - prev_score, 2) if prev_score is not None else 0.0
        trend.append(
            TrendPoint(
                scan_id=s.id,
                timestamp=s.timestamp,
                score=s.score,
                delta=delta,
            )
        )
        prev_score = s.score

    return ComplianceReportData(
        scan_id=scan_match.id,
        timestamp=scan_match.timestamp,
        provider=provider,
        score=scan_match.score,
        total_controls=total_cnt,
        passed_controls=passed_cnt,
        failed_controls=failed_cnt,
        compliance_rate=comp_rate,
        controls=controls_list,
        top_risks=top_risks,
        trend=trend,
    )


def generate_compliance_html(data: ComplianceReportData) -> str:
    trend_rows = ""
    for tp in data.trend[-10:]:
        delta_str = f"+{tp.delta:.2f}" if tp.delta > 0 else f"{tp.delta:.2f}"
        delta_color = "#16a34a" if tp.delta > 0 else ("#dc2626" if tp.delta < 0 else "#64748b")
        trend_rows += f"""
        <tr>
            <td>{tp.timestamp.strftime('%Y-%m-%d %H:%M UTC')}</td>
            <td><code>{html.escape(tp.scan_id[:8])}</code></td>
            <td><b>{tp.score:.1f}%</b></td>
            <td style="color:{delta_color}; font-weight:600;">{delta_str}</td>
        </tr>
        """

    risk_rows = ""
    for r in data.top_risks:
        sev = r["severity"].upper()
        badge_bg = (
            "#ef4444"
            if sev == "CRITICAL"
            else "#f97316"
            if sev == "HIGH"
            else "#eab308"
            if sev == "MEDIUM"
            else "#22c55e"
        )
        risk_rows += f"""
        <tr>
            <td><span class="badge" style="background:{badge_bg};">{html.escape(sev)}</span></td>
            <td><code>{html.escape(r['cis_id'])}</code></td>
            <td><b>{html.escape(r['title'])}</b></td>
            <td><code>{html.escape(r['resource_id'])}</code></td>
            <td>{r['risk_score']:.1f}</td>
            <td class="remediation">{html.escape(r['remediation'])}</td>
        </tr>
        """

    control_rows = ""
    for c in data.controls:
        status_bg = "#22c55e" if c.status == "PASS" else "#ef4444"
        res_info = html.escape(", ".join(c.failing_resources)) if c.failing_resources else "None"
        control_rows += f"""
        <tr>
            <td><b>{html.escape(c.cis_id)}</b></td>
            <td>{html.escape(c.title)}</td>
            <td><span class="badge" style="background:#475569;">{html.escape(c.severity)}</span></td>
            <td><span class="badge" style="background:{status_bg};">{html.escape(c.status)}</span></td>
            <td><small>{res_info}</small></td>
        </tr>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>CIS Compliance Report - {html.escape(data.scan_id)}</title>
<style>
    body {{
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
        color: #1e293b;
        background: #f8fafc;
        margin: 0;
        padding: 24px;
        line-height: 1.5;
    }}
    .container {{
        max-width: 1100px;
        margin: 0 auto;
        background: #ffffff;
        border-radius: 12px;
        box-shadow: 0 4px 12px rgba(0,0,0,0.06);
        padding: 32px;
    }}
    h1, h2, h3 {{ color: #0f172a; margin-top: 0; }}
    .header {{
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        border-bottom: 2px solid #e2e8f0;
        padding-bottom: 16px;
        margin-bottom: 24px;
    }}
    .metrics-grid {{
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 16px;
        margin-bottom: 32px;
    }}
    .metric-card {{
        background: #f1f5f9;
        border-radius: 8px;
        padding: 16px;
        text-align: center;
        border-top: 4px solid #2563eb;
    }}
    .metric-value {{
        font-size: 28px;
        font-weight: 700;
        color: #0f172a;
    }}
    .metric-label {{
        font-size: 13px;
        color: #64748b;
        text-transform: uppercase;
        margin-top: 4px;
    }}
    table {{
        width: 100%;
        border-collapse: collapse;
        margin-bottom: 32px;
        font-size: 14px;
    }}
    th, td {{
        padding: 10px 12px;
        text-align: left;
        border-bottom: 1px solid #e2e8f0;
    }}
    th {{
        background: #f8fafc;
        font-weight: 600;
        color: #475569;
    }}
    .badge {{
        display: inline-block;
        padding: 3px 8px;
        border-radius: 4px;
        color: #ffffff;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.5px;
    }}
    .remediation {{ font-size: 12px; color: #475569; }}
    code {{ background: #e2e8f0; padding: 2px 5px; border-radius: 4px; font-size: 12px; }}
    @media print {{
        body {{ background: #fff; padding: 0; }}
        .container {{ box-shadow: none; padding: 0; }}
    }}
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <div>
            <h1>CIS Benchmark Compliance Report</h1>
            <p style="color:#64748b; margin:0;">
                Provider: <b>{data.provider.upper()}</b> &bull;
                Scan ID: <code>{html.escape(data.scan_id)}</code> &bull;
                Date: {data.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}
            </p>
        </div>
        <div style="text-align: right;">
            <div style="font-size: 36px; font-weight:800; color:{'#16a34a' if data.score >= 80 else ('#ea580c' if data.score >= 50 else '#dc2626')};">
                {data.score:.1f}%
            </div>
            <div style="font-size:12px; color:#64748b;">POSTURE SCORE</div>
        </div>
    </div>

    <div class="metrics-grid">
        <div class="metric-card" style="border-top-color:#2563eb;">
            <div class="metric-value">{data.score:.1f}%</div>
            <div class="metric-label">Posture Score</div>
        </div>
        <div class="metric-card" style="border-top-color:#16a34a;">
            <div class="metric-value">{data.passed_controls}</div>
            <div class="metric-label">Controls Passed</div>
        </div>
        <div class="metric-card" style="border-top-color:#dc2626;">
            <div class="metric-value">{data.failed_controls}</div>
            <div class="metric-label">Controls Failed</div>
        </div>
        <div class="metric-card" style="border-top-color:#0891b2;">
            <div class="metric-value">{data.compliance_rate:.1f}%</div>
            <div class="metric-label">CIS Compliance Rate</div>
        </div>
    </div>

    <h2>📈 Posture Score Trend</h2>
    <table>
        <thead>
            <tr><th>Scan Time</th><th>Scan ID</th><th>Score</th><th>Change</th></tr>
        </thead>
        <tbody>
            {trend_rows}
        </tbody>
    </table>

    <h2>🚨 Top Security Risks</h2>
    <table>
        <thead>
            <tr><th>Severity</th><th>CIS Control</th><th>Finding</th><th>Resource</th><th>Risk Score</th><th>Remediation</th></tr>
        </thead>
        <tbody>
            {risk_rows if risk_rows else '<tr><td colspan="6" style="text-align:center;">No open risks detected!</td></tr>'}
        </tbody>
    </table>

    <h2>🛡️ CIS Benchmark Controls (Pass / Fail)</h2>
    <table>
        <thead>
            <tr><th style="width:10%;">Control</th><th style="width:40%;">Title</th><th style="width:12%;">Severity</th><th style="width:10%;">Status</th><th style="width:28%;">Failing Resources</th></tr>
        </thead>
        <tbody>
            {control_rows}
        </tbody>
    </table>
</div>
</body>
</html>
"""


def generate_compliance_pdf(data: ComplianceReportData) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36,
    )
    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "DocTitle",
        parent=styles["Title"],
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0f172a"),
        alignment=0,
    )
    h2_style = ParagraphStyle(
        "DocH2",
        parent=styles["Heading2"],
        fontSize=13,
        leading=16,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=14,
        spaceAfter=6,
    )
    cell_style = ParagraphStyle(
        "Cell",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#1e293b"),
    )
    cell_bold = ParagraphStyle(
        "CellBold",
        parent=cell_style,
        fontName="Helvetica-Bold",
    )
    header_cell = ParagraphStyle(
        "HCell",
        parent=cell_style,
        fontName="Helvetica-Bold",
        textColor=colors.white,
    )

    story: list[Any] = []

    story.append(Paragraph("<b>CIS Benchmark Compliance Report</b>", title_style))
    story.append(Spacer(1, 4))
    meta_text = (
        f"<b>Scan ID:</b> {data.scan_id} &nbsp;|&nbsp; "
        f"<b>Provider:</b> {data.provider.upper()} &nbsp;|&nbsp; "
        f"<b>Timestamp:</b> {data.timestamp.strftime('%Y-%m-%d %H:%M UTC')}"
    )
    story.append(Paragraph(meta_text, cell_style))
    story.append(Spacer(1, 10))

    summary_table_data = [
        [
            Paragraph("<b>Posture Score</b>", header_cell),
            Paragraph("<b>CIS Compliance Rate</b>", header_cell),
            Paragraph("<b>Controls Passed</b>", header_cell),
            Paragraph("<b>Controls Failed</b>", header_cell),
            Paragraph("<b>Total Controls</b>", header_cell),
        ],
        [
            Paragraph(f"<b>{data.score:.1f}%</b>", cell_bold),
            Paragraph(f"<b>{data.compliance_rate:.1f}%</b>", cell_bold),
            Paragraph(f"<font color='green'><b>{data.passed_controls}</b></font>", cell_bold),
            Paragraph(f"<font color='red'><b>{data.failed_controls}</b></font>", cell_bold),
            Paragraph(f"<b>{data.total_controls}</b>", cell_bold),
        ],
    ]
    sum_t = Table(summary_table_data, colWidths=[108, 108, 108, 108, 108])
    sum_t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(sum_t)
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>Score Trend</b>", h2_style))
    trend_table_data = [
        [
            Paragraph("Scan Timestamp", header_cell),
            Paragraph("Scan ID", header_cell),
            Paragraph("Posture Score", header_cell),
            Paragraph("Change", header_cell),
        ]
    ]
    for tp in data.trend[-8:]:
        delta_str = f"+{tp.delta:.2f}" if tp.delta > 0 else f"{tp.delta:.2f}"
        d_color = "green" if tp.delta > 0 else ("red" if tp.delta < 0 else "black")
        trend_table_data.append(
            [
                Paragraph(tp.timestamp.strftime("%Y-%m-%d %H:%M"), cell_style),
                Paragraph(tp.scan_id[:12], cell_style),
                Paragraph(f"{tp.score:.1f}%", cell_bold),
                Paragraph(f"<font color='{d_color}'>{delta_str}</font>", cell_bold),
            ]
        )
    trend_t = Table(trend_table_data, colWidths=[160, 160, 110, 110])
    trend_t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(trend_t)
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>Top Security Risks</b>", h2_style))
    risks_table_data = [
        [
            Paragraph("Severity", header_cell),
            Paragraph("Control", header_cell),
            Paragraph("Title", header_cell),
            Paragraph("Resource", header_cell),
            Paragraph("Risk", header_cell),
        ]
    ]
    for r in data.top_risks[:8]:
        sev = r["severity"].upper()
        s_color = (
            "red"
            if sev == "CRITICAL"
            else "orange"
            if sev == "HIGH"
            else "purple"
            if sev == "MEDIUM"
            else "green"
        )
        risks_table_data.append(
            [
                Paragraph(f"<font color='{s_color}'><b>{sev}</b></font>", cell_bold),
                Paragraph(r["cis_id"], cell_style),
                Paragraph(r["title"], cell_style),
                Paragraph(r["resource_id"], cell_style),
                Paragraph(f"{r['risk_score']:.1f}", cell_style),
            ]
        )
    if len(risks_table_data) == 1:
        risks_table_data.append(
            [Paragraph("None", cell_style), Paragraph("-", cell_style), Paragraph("No active risks", cell_style), Paragraph("-", cell_style), Paragraph("-", cell_style)]
        )
    risks_t = Table(risks_table_data, colWidths=[65, 55, 190, 180, 50])
    risks_t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(risks_t)
    story.append(Spacer(1, 12))

    story.append(Paragraph("<b>CIS Controls Evaluation (Pass / Fail)</b>", h2_style))
    controls_table_data = [
        [
            Paragraph("Control", header_cell),
            Paragraph("Title", header_cell),
            Paragraph("Severity", header_cell),
            Paragraph("Status", header_cell),
            Paragraph("Failing Resources", header_cell),
        ]
    ]
    for c in data.controls:
        status_color = "green" if c.status == "PASS" else "red"
        res_text = ", ".join(c.failing_resources) if c.failing_resources else "None"
        controls_table_data.append(
            [
                Paragraph(f"<b>{c.cis_id}</b>", cell_style),
                Paragraph(c.title, cell_style),
                Paragraph(c.severity, cell_style),
                Paragraph(f"<font color='{status_color}'><b>{c.status}</b></font>", cell_bold),
                Paragraph(res_text, cell_style),
            ]
        )
    ctrl_t = Table(controls_table_data, colWidths=[55, 205, 55, 50, 175], repeatRows=1)
    ctrl_t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(ctrl_t)

    doc.build(story)
    return buffer.getvalue()


def get_compliance_report(
    scan_id: str,
    report_format: str = "html",
    engine: Engine | None = None,
    rules_dir: Path | None = None,
) -> str | bytes:
    data = build_compliance_report_data(scan_id, engine=engine, rules_dir=rules_dir)
    if report_format.lower() == "pdf":
        return generate_compliance_pdf(data)
    return generate_compliance_html(data)
