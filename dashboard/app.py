"""CSPM Streamlit Dashboard – calls the FastAPI backend.

Pages: Overview · Findings · Trend · Drift
Run:  streamlit run dashboard/app.py
"""

from __future__ import annotations

from typing import Any

import plotly.graph_objects as go  # type: ignore[import-untyped]
import streamlit as st

from dashboard.api_client import (
    get_attack_paths,
    get_drift,
    get_findings,
    get_report_html,
    get_report_pdf,
    get_score_trend,
    list_scans,
    trigger_scan,
)

# ── page config & dark theme ───────────────────────────────────────────
st.set_page_config(page_title="CSPM Dashboard", layout="wide")

DARK_CSS: str = """
<style>
    /* dark background */
    .stApp { background-color: #0e1117; color: #fafafa; }
    /* sidebar */
    section[data-testid="stSidebar"] { background-color: #161b22; }
    /* metric cards */
    div[data-testid="stMetric"] {
        background: #161b22; border-radius: 8px; padding: 12px 16px;
    }
    /* expander */
    details { background: #161b22; border-radius: 8px; }
    /* code blocks */
    pre { background: #1a1e26 !important; }
</style>
"""
st.markdown(DARK_CSS, unsafe_allow_html=True)

# ── sidebar navigation ─────────────────────────────────────────────────
page: str = st.sidebar.radio(
    "Navigation",
    ["Overview", "Findings", "Trend", "Drift", "Attack Paths"],
    index=0,
)  # type: ignore[assignment]

st.sidebar.markdown("---")
provider_filter: str = st.sidebar.selectbox(
    "Provider Filter",
    ["All", "AWS", "Azure"],
    index=0,
)  # type: ignore[assignment]

SEVERITY_ORDER: dict[str, int] = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#ff4b4b",
    "HIGH": "#ffa62f",
    "MEDIUM": "#ffd93d",
    "LOW": "#6bcb77",
}


# ── helpers ─────────────────────────────────────────────────────────────
def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev: str = f.get("severity", "LOW")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _gauge(score: float) -> go.Figure:
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            title={"text": "Posture Score", "font": {"color": "#fafafa", "size": 20}},
            number={"font": {"color": "#fafafa", "size": 48}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#555"},
                "bar": {"color": "#58a6ff"},
                "bgcolor": "#161b22",
                "steps": [
                    {"range": [0, 40], "color": "#ff4b4b"},
                    {"range": [40, 70], "color": "#ffa62f"},
                    {"range": [70, 90], "color": "#ffd93d"},
                    {"range": [90, 100], "color": "#6bcb77"},
                ],
            },
        )
    )
    fig.update_layout(
        paper_bgcolor="#0e1117",
        plot_bgcolor="#0e1117",
        font_color="#fafafa",
        height=300,
        margin=dict(t=60, b=20, l=40, r=40),
    )
    return fig


def _render_finding(f: dict[str, Any]) -> None:
    sev: str = f.get("severity", "LOW")
    color: str = SEVERITY_COLORS.get(sev, "#888")
    prov: str = f.get("provider") or ("azure" if "/subscriptions/" in f.get("resource_id", "") else "aws")
    label: str = (
        f":{color}[**{sev}**] [{prov.upper()}] "
        f"`{f.get('cis_id', '')}` — {f.get('title', '')} "
        f"(`{f.get('resource_id', '')}`)"
    )
    with st.expander(label):
        st.markdown(f"**Remediation:** {f.get('remediation', 'N/A')}")
        cli: str = f.get("aws_cli_fix", "")
        az_cli: str = f.get("azure_cli_fix", "")
        tf: str = f.get("terraform_fix", "")
        if cli:
            st.markdown("**AWS CLI Fix**")
            st.code(cli, language="bash")
        if az_cli:
            st.markdown("**Azure CLI Fix**")
            st.code(az_cli, language="bash")
        if tf:
            st.markdown("**Terraform Fix**")
            st.code(tf, language="hcl")


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  OVERVIEW PAGE
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
if page == "Overview":
    st.title("📊 Overview")

    scans: list[dict[str, Any]] = list_scans()
    if not scans:
        st.info("No scans yet. Run a scan from the sidebar.")
        scan_choice = st.sidebar.selectbox("Run Scan for", ["AWS", "Azure"], index=0)
        if st.sidebar.button("Run fixture scan"):
            if scan_choice == "Azure":
                trigger_scan("fixtures/azure_insecure.json", provider="azure")
            else:
                trigger_scan("fixtures/aws_insecure.json", provider="aws")
            st.rerun()
    else:
        latest: dict[str, Any] = scans[0]
        raw_findings: list[dict[str, Any]] = get_findings(latest["id"])

        if provider_filter != "All":
            findings: list[dict[str, Any]] = [
                f for f in raw_findings
                if (f.get("provider") or ("azure" if "/subscriptions/" in f.get("resource_id", "") else "aws")).lower() == provider_filter.lower()
            ]
        else:
            findings = raw_findings

        col_gauge, col_counts = st.columns([1, 1])
        with col_gauge:
            st.plotly_chart(_gauge(latest["score"]), use_container_width=True)
        with col_counts:
            counts: dict[str, int] = _severity_counts(findings)
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Critical", counts["CRITICAL"])
            c2.metric("High", counts["HIGH"])
            c3.metric("Medium", counts["MEDIUM"])
            c4.metric("Low", counts["LOW"])
            st.metric("Total findings", len(findings))

        st.markdown("---")
        st.subheader("📑 Compliance Report")
        col_dl1, col_dl2 = st.columns([1, 1])
        with col_dl1:
            try:
                pdf_data = get_report_pdf(latest["id"])
                st.download_button(
                    label="📥 Download report (PDF)",
                    data=pdf_data,
                    file_name=f"compliance_report_{latest['id'][:8]}.pdf",
                    mime="application/pdf",
                    key="dl_report_pdf_btn",
                )
            except Exception:
                st.button("📥 Download report (PDF)", disabled=True, key="dl_report_pdf_dis")
        with col_dl2:
            try:
                html_data = get_report_html(latest["id"])
                st.download_button(
                    label="🌐 Download report (HTML)",
                    data=html_data,
                    file_name=f"compliance_report_{latest['id'][:8]}.html",
                    mime="text/html",
                    key="dl_report_html_btn",
                )
            except Exception:
                st.button("🌐 Download report (HTML)", disabled=True, key="dl_report_html_dis")

        st.sidebar.markdown("---")
        st.sidebar.markdown("**Compliance Report**")
        try:
            st.sidebar.download_button(
                label="📥 Download report",
                data=get_report_pdf(latest["id"]),
                file_name=f"compliance_report_{latest['id'][:8]}.pdf",
                mime="application/pdf",
                key="sidebar_dl_report_btn",
            )
        except Exception:
            pass
        scan_choice = st.sidebar.selectbox("Run Scan for", ["AWS", "Azure"], index=0)
        if st.sidebar.button("Run fixture scan"):
            if scan_choice == "Azure":
                trigger_scan("fixtures/azure_insecure.json", provider="azure")
            else:
                trigger_scan("fixtures/aws_insecure.json", provider="aws")
            st.rerun()

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  FINDINGS PAGE
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
elif page == "Findings":
    st.title("🔍 Findings")

    scans = list_scans()
    if not scans:
        st.info("No scans available.")
    else:
        scan_ids: list[str] = [s["id"] for s in scans]
        selected_scan: str = st.sidebar.selectbox(
            "Scan", scan_ids, index=0
        )  # type: ignore[assignment]
        try:
            st.sidebar.download_button(
                label="📥 Download report",
                data=get_report_pdf(selected_scan),
                file_name=f"compliance_report_{selected_scan[:8]}.pdf",
                mime="application/pdf",
                key=f"dl_findings_pdf_{selected_scan[:8]}",
            )
        except Exception:
            pass
        findings = get_findings(selected_scan)

        def _get_provider(f: dict[str, Any]) -> str:
            p = f.get("provider")
            if p:
                return p.lower()
            return "azure" if "/subscriptions/" in f.get("resource_id", "") else "aws"

        # filters
        all_sevs: list[str] = sorted(
            {f.get("severity", "") for f in findings},
            key=lambda s: SEVERITY_ORDER.get(s, 99),
        )
        all_cats: list[str] = sorted({f.get("category", "unknown") for f in findings})
        all_providers: list[str] = sorted({_get_provider(f) for f in findings})
        if not all_providers:
            all_providers = ["aws", "azure"]

        default_provs = [p for p in all_providers if provider_filter == "All" or p == provider_filter.lower()]
        if not default_provs:
            default_provs = all_providers

        fc1, fc2, fc3 = st.columns(3)
        with fc1:
            sel_sev: list[str] = st.multiselect("Severity", all_sevs, default=all_sevs)
        with fc2:
            sel_cat: list[str] = st.multiselect("Category", all_cats, default=all_cats)
        with fc3:
            sel_prov: list[str] = st.multiselect("Provider", all_providers, default=default_provs)

        filtered: list[dict[str, Any]] = [
            f
            for f in findings
            if f.get("severity") in sel_sev
            and f.get("category", "unknown") in sel_cat
            and _get_provider(f) in sel_prov
        ]

        filtered.sort(key=lambda f: SEVERITY_ORDER.get(f.get("severity", "LOW"), 99))

        st.caption(f"Showing {len(filtered)} of {len(findings)} findings")
        for f in filtered:
            _render_finding(f)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  TREND PAGE
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
elif page == "Trend":
    st.title("📈 Score Trend")

    trend: list[dict[str, Any]] = get_score_trend()
    if len(trend) < 2:
        st.info("Need at least 2 scans to show a trend.")
    else:
        timestamps: list[str] = [t["timestamp"] for t in trend]
        scores: list[float] = [t["score"] for t in trend]

        fig = go.Figure()
        fig.add_trace(
            go.Scatter(
                x=timestamps,
                y=scores,
                mode="lines+markers",
                line={"color": "#58a6ff", "width": 3},
                marker={"size": 8, "color": "#58a6ff"},
                name="Score",
            )
        )
        fig.update_layout(
            paper_bgcolor="#0e1117",
            plot_bgcolor="#161b22",
            font_color="#fafafa",
            xaxis_title="Scan Time",
            yaxis_title="Posture Score",
            yaxis={"range": [0, 105]},
            height=450,
            margin=dict(t=30, b=40, l=50, r=20),
        )
        st.plotly_chart(fig, use_container_width=True)

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  DRIFT PAGE
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
elif page == "Drift":
    st.title("🔄 Drift")

    scans = list_scans()
    if len(scans) < 2:
        st.info("Need at least 2 scans to compare.")
    else:
        scan_ids = [s["id"] for s in scans]
        dc1, dc2 = st.columns(2)
        with dc1:
            scan_a: str = st.selectbox(
                "Baseline scan", scan_ids, index=1
            )  # type: ignore[assignment]
        with dc2:
            scan_b: str = st.selectbox(
                "Current scan", scan_ids, index=0
            )  # type: ignore[assignment]

        if scan_a == scan_b:
            st.warning("Select two different scans.")
        else:
            drift: dict[str, Any] = get_drift(scan_a, scan_b)

            m1, m2, m3 = st.columns(3)
            m1.metric("New findings", len(drift.get("new", [])))
            m2.metric("Resolved", len(drift.get("resolved", [])))
            m3.metric("Changed", len(drift.get("changed", [])))

            if drift.get("new"):
                st.subheader("🆕 New findings")
                for f in drift["new"]:
                    _render_finding(f)

            if drift.get("resolved"):
                st.subheader("✅ Resolved findings")
                for f in drift["resolved"]:
                    _render_finding(f)

            if drift.get("changed"):
                st.subheader("🔀 Changed findings")
                for c in drift["changed"]:
                    nf: dict[str, Any] = c.get("new_finding", {})
                    of: dict[str, Any] = c.get("old_finding", {})
                    changes: dict[str, Any] = c.get("field_changes", {})
                    label = (
                        f"`{nf.get('rule_id', '')}` on "
                        f"`{nf.get('resource_id', '')}`"
                    )
                    with st.expander(label):
                        for field, diff in changes.items():
                            st.markdown(
                                f"**{field}**: "
                                f"`{diff.get('old', '')}` → `{diff.get('new', '')}`"
                            )


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  ATTACK PATHS PAGE
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
elif page == "Attack Paths":
    st.title("🔴 Attack Paths")

    fixture_path: str = st.sidebar.text_input(
        "Fixture path", value="fixtures/aws_insecure.json"
    )
    ap_provider: str = st.sidebar.selectbox("Attack Path Provider", ["aws", "azure"], index=0)
    if st.sidebar.button("Analyse"):
        st.session_state["ap_data"] = get_attack_paths(fixture_path or None, provider=ap_provider)

    ap_data: dict[str, Any] | None = st.session_state.get("ap_data")

    if ap_data is None:
        st.info("Click **Analyse** to compute attack paths.")
    else:
        attack_paths: list[dict[str, Any]] = ap_data.get("paths", [])
        st.metric("Attack paths found", len(attack_paths))

        if not attack_paths:
            st.success("No attack paths found – nice!")
        else:
            # ── build Plotly graph ──────────────────────────────────────
            import networkx as nx  # type: ignore[import-untyped]

            g: nx.DiGraph = nx.DiGraph()

            # Collect all nodes/edges from paths
            attack_edges: set[tuple[str, str]] = set()
            for ap in attack_paths:
                for edge in ap.get("edges", []):
                    src: str = edge["from"]
                    dst: str = edge["to"]
                    g.add_edge(src, dst, relation=edge.get("relation", ""))
                    attack_edges.add((src, dst))

            pos: dict[str, tuple[float, float]] = nx.spring_layout(g, seed=42, k=2.0)

            # Non-attack edges (grey)
            normal_edge_x: list[float | None] = []
            normal_edge_y: list[float | None] = []
            attack_edge_x: list[float | None] = []
            attack_edge_y: list[float | None] = []

            for u, v in g.edges():
                x0, y0 = pos[u]
                x1, y1 = pos[v]
                if (u, v) in attack_edges:
                    attack_edge_x += [x0, x1, None]
                    attack_edge_y += [y0, y1, None]
                else:
                    normal_edge_x += [x0, x1, None]
                    normal_edge_y += [y0, y1, None]

            fig = go.Figure()

            # Normal edges
            fig.add_trace(go.Scatter(
                x=normal_edge_x, y=normal_edge_y,
                mode="lines", line={"width": 1, "color": "#555"},
                hoverinfo="none", showlegend=False,
            ))

            # Attack edges (RED)
            fig.add_trace(go.Scatter(
                x=attack_edge_x, y=attack_edge_y,
                mode="lines", line={"width": 3, "color": "#ff4b4b"},
                hoverinfo="none", name="Attack path",
            ))

            # Nodes
            node_x: list[float] = []
            node_y: list[float] = []
            node_text: list[str] = []
            node_color: list[str] = []
            for node in g.nodes():
                x, y = pos[node]
                node_x.append(x)
                node_y.append(y)
                label: str = node.split("/")[-1].split(":::")[-1] if "/" in node or ":::" in node else node
                node_text.append(label)
                if node == "internet":
                    node_color.append("#ff4b4b")
                else:
                    node_color.append("#58a6ff")

            fig.add_trace(go.Scatter(
                x=node_x, y=node_y,
                mode="markers+text",
                marker={"size": 18, "color": node_color, "line": {"width": 1, "color": "#333"}},
                text=node_text, textposition="top center",
                textfont={"color": "#fafafa", "size": 10},
                hoverinfo="text", showlegend=False,
            ))

            fig.update_layout(
                paper_bgcolor="#0e1117",
                plot_bgcolor="#0e1117",
                font_color="#fafafa",
                height=600,
                margin=dict(t=30, b=20, l=20, r=20),
                xaxis={"showgrid": False, "zeroline": False, "showticklabels": False},
                yaxis={"showgrid": False, "zeroline": False, "showticklabels": False},
            )

            st.plotly_chart(fig, use_container_width=True)

            # ── ranked path list ───────────────────────────────────────
            st.subheader("Ranked Attack Paths")
            for idx, ap in enumerate(attack_paths, 1):
                path_str: str = " → ".join(
                    n.split("/")[-1].split(":::")[-1] if "/" in n or ":::" in n else n
                    for n in ap["path"]
                )
                sev_color: str = "#ff4b4b" if ap["risk_score"] >= 10 else "#ffa62f" if ap["risk_score"] >= 5 else "#ffd93d"
                with st.expander(f":{sev_color}[**#{idx}**] Risk {ap['risk_score']} — {path_str}"):
                    st.markdown(f"**Target:** `{ap['target']}`  ({ap['target_type']})")
                    st.markdown(f"**Risk score:** {ap['risk_score']}")
                    for edge in ap["edges"]:
                        st.markdown(f"- `{edge['from']}` —*{edge['relation']}*→ `{edge['to']}`")
