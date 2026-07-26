"""
Windows Service & Process Monitoring Agent — Report Dashboard
=================================================================
A companion visualization console for the monitoring agent.

The agent (main.py) runs locally on the Windows endpoint being
monitored and produces reports/detection_report.json. This dashboard
is deploy-anywhere (Streamlit Cloud) — upload that JSON report here
to get an interactive, filterable view of the findings.

This mirrors real EDR/SIEM architecture: a lightweight agent on the
endpoint, and a separate console for visualizing/triaging results.

Run locally:   streamlit run dashboard.py
Deploy:        push to GitHub, then deploy on share.streamlit.io
                pointing at this file.
"""

import json
from collections import Counter
from datetime import datetime

import pandas as pd
import plotly.express as px
import streamlit as st

st.set_page_config(
    page_title="Process Monitoring Agent — Report Dashboard",
    page_icon="🛡️",
    layout="wide",
)

SEVERITY_COLORS = {
    "critical": "#b91c1c",
    "high": "#c2410c",
    "medium": "#a16207",
    "low": "#4b5563",
}
SEVERITY_ORDER = ["critical", "high", "medium", "low"]

SAMPLE_REPORT = [
    {"timestamp": "2026-07-26T10:15:00", "category": "process_tree", "severity": "high",
     "target": "PID 4821 (cmd.exe)", "message": "'winword.exe' spawned 'cmd.exe' — matches known suspicious pattern"},
    {"timestamp": "2026-07-26T10:15:00", "category": "service_audit", "severity": "high",
     "target": "Service 'UpdaterSvc' (System Update Helper)",
     "message": "Binary path outside trusted system directories: C:\\Users\\Public\\updater.exe"},
    {"timestamp": "2026-07-26T10:15:00", "category": "process_detection", "severity": "critical",
     "target": "PID 5510 (mimikatz.exe)", "message": "Process name matches known-malicious blacklist"},
    {"timestamp": "2026-07-26T10:15:00", "category": "process_detection", "severity": "high",
     "target": "PID 6102 (invoice_2026.exe)",
     "message": "Executing from suspicious location: C:\\Users\\Yashas\\Downloads\\invoice_2026.exe"},
    {"timestamp": "2026-07-26T10:15:00", "category": "process_detection", "severity": "low",
     "target": "PID 3390 (steam.exe)", "message": "Process not present on approved whitelist"},
]


def load_report(uploaded_file):
    data = json.load(uploaded_file)
    return pd.DataFrame(data)


def render_summary(df):
    counts = Counter(df["severity"])
    cols = st.columns(5)
    cols[0].metric("Total Alerts", len(df))
    for i, sev in enumerate(SEVERITY_ORDER, start=1):
        cols[i].metric(sev.title(), counts.get(sev, 0))


def render_charts(df):
    left, right = st.columns(2)

    with left:
        sev_counts = df["severity"].value_counts().reindex(SEVERITY_ORDER).fillna(0).reset_index()
        sev_counts.columns = ["severity", "count"]
        fig = px.bar(
            sev_counts, x="severity", y="count", color="severity",
            color_discrete_map=SEVERITY_COLORS, title="Alerts by Severity",
        )
        fig.update_layout(showlegend=False, height=340)
        st.plotly_chart(fig, use_container_width=True)

    with right:
        cat_counts = df["category"].value_counts().reset_index()
        cat_counts.columns = ["category", "count"]
        fig2 = px.pie(
            cat_counts, names="category", values="count", title="Alerts by Category",
            hole=0.45,
        )
        fig2.update_layout(height=340)
        st.plotly_chart(fig2, use_container_width=True)


def render_table(df):
    st.subheader("Findings")

    filter_cols = st.columns([1, 1, 2])
    with filter_cols[0]:
        sev_filter = st.multiselect("Severity", SEVERITY_ORDER, default=SEVERITY_ORDER)
    with filter_cols[1]:
        cat_options = sorted(df["category"].unique().tolist())
        cat_filter = st.multiselect("Category", cat_options, default=cat_options)
    with filter_cols[2]:
        search = st.text_input("Search target / message", "")

    filtered = df[df["severity"].isin(sev_filter) & df["category"].isin(cat_filter)]
    if search:
        mask = (
            filtered["target"].str.contains(search, case=False, na=False)
            | filtered["message"].str.contains(search, case=False, na=False)
        )
        filtered = filtered[mask]

    filtered = filtered.copy()
    filtered["severity_rank"] = filtered["severity"].apply(
        lambda s: SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else 9
    )
    filtered = filtered.sort_values("severity_rank").drop(columns="severity_rank")

    def _style_severity(val):
        color = SEVERITY_COLORS.get(val, "#4b5563")
        return f"color: {color}; font-weight: 600; text-transform: uppercase;"

    st.dataframe(
        filtered.style.map(_style_severity, subset=["severity"]),
        use_container_width=True,
        height=420,
    )
    st.caption(f"Showing {len(filtered)} of {len(df)} total alerts")


def main():
    st.title("🛡️ Windows Service & Process Monitoring Agent")
    st.markdown(
        "Upload a `detection_report.json` generated by the monitoring agent "
        "(`python main.py` on the endpoint) to explore its findings. "
        "[View the agent source on GitHub](https://github.com/Yashas1604/windows-process-monitoring-agent)"
    )

    with st.sidebar:
        st.header("Load a Report")
        uploaded = st.file_uploader("detection_report.json", type=["json"])
        use_sample = st.checkbox("Use sample report instead", value=uploaded is None)
        st.divider()
        st.markdown(
            "**How this fits together**\n\n"
            "The agent runs locally on the Windows machine being monitored "
            "and produces a JSON report. This dashboard is the visualization "
            "console — deployed separately, same pattern as a real EDR "
            "agent + console architecture."
        )

    if uploaded is not None and not use_sample:
        try:
            df = load_report(uploaded)
        except Exception as e:
            st.error(f"Couldn't parse that file as a detection report: {e}")
            return
    else:
        df = pd.DataFrame(SAMPLE_REPORT)
        st.info("Showing a sample report. Upload your own `detection_report.json` in the sidebar to see real scan results.")

    if df.empty:
        st.success("No alerts in this report — system clean.")
        return

    render_summary(df)
    st.divider()
    render_charts(df)
    st.divider()
    render_table(df)


if __name__ == "__main__":
    main()
