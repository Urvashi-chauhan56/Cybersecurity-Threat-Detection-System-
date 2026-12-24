import pandas as pd
import plotly.express as px
import streamlit as st

from src.alert_engine import alerts_to_csv_bytes, combine_alerts
from src.config import (
    DEFAULT_SEED,
    REQUIRED_LOGIN_COLS,
    REQUIRED_NETWORK_COLS,
    SAMPLE_LOGIN_PATH,
    SAMPLE_NETWORK_PATH,
)
from src.ingestion import (
    generate_sample_login_logs,
    generate_sample_network_logs,
    load_and_validate_csv,
)
from src.login_rules import detect_login_threats
from src.network_model import detect_network_anomalies

st.set_page_config(
    page_title="Cybersecurity Threat Detection System",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Cyber Command Obsidian + Electric Emerald (#10B981) & Crimson (#F43F5E) Theme
st.markdown(
    """
    <style>
    .stApp {
        background: radial-gradient(circle at 82% 10%, rgba(16, 185, 129, 0.14), transparent 34%),
                    radial-gradient(circle at 12% 88%, rgba(244, 63, 94, 0.12), transparent 34%),
                    linear-gradient(145deg, #050A14 0%, #0A1322 52%, #060B15 100%);
        color: #F8FAFC;
        font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    }
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #030710 0%, #08101E 100%);
        border-right: 1px solid rgba(16, 185, 129, 0.24);
    }
    section[data-testid="stSidebar"] * { color: #E2E8F0 !important; }
    .hero-card {
        background: linear-gradient(125deg, rgba(10, 19, 34, 0.94) 0%, rgba(20, 18, 34, 0.80) 100%);
        border: 1px solid rgba(16, 185, 129, 0.36);
        border-left: 5px solid #10B981;
        border-radius: 16px;
        padding: 1.35rem 1.75rem;
        margin-bottom: 1.1rem;
    }
    div[data-testid="stMetric"] {
        background: rgba(12, 20, 36, 0.88);
        border: 1px solid rgba(148, 163, 184, 0.16);
        border-top: 3px solid #10B981;
        border-radius: 12px;
        padding: 0.9rem 1.1rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def main() -> None:
    st.sidebar.title("🛡️ Threat Detection SOC")
    st.sidebar.caption("Offline • Read-Only • Authorized Logs Only")

    st.sidebar.subheader("Detection Parameters")
    fail_threshold = st.sidebar.slider("Login Failure Threshold", 2, 10, 3)
    window_min = st.sidebar.slider("Login Window (minutes)", 5, 60, 15, 5)
    contamination = st.sidebar.slider("Network Anomaly Contamination", 0.02, 0.20, 0.06, 0.01)

    st.sidebar.markdown("---")
    if st.sidebar.button("Reset Analysis", use_container_width=True):
        for k in ("login_df", "login_rep", "net_df", "net_rep"):
            st.session_state.pop(k, None)
        st.rerun()

    st.markdown(
        """
        <div class="hero-card">
            <h1 style="margin:0;color:#F8FAFC;">Cybersecurity Threat Detection System</h1>
            <p style="color:#CBD5E1;margin:0.35rem 0 0;">
                Analyze authorized login authentication logs and network flow records using explainable rule-based checks and Scikit-learn Isolation Forest anomaly detection.
                <em>Alerts are investigative leads for human review, not proof of compromise.</em>
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Data Input Section
    c_l, c_n = st.columns(2)
    with c_l:
        st.subheader("1. Login Logs (CSV)")
        up_login = st.file_uploader("Upload Login CSV", type=["csv"], key="up_login")
        if st.button("Load Synthetic Login Sample", use_container_width=True):
            path = generate_sample_login_logs(SAMPLE_LOGIN_PATH, n_rows=240, seed=DEFAULT_SEED)
            df, rep = load_and_validate_csv(path, REQUIRED_LOGIN_COLS)
            st.session_state["login_df"] = df
            st.session_state["login_rep"] = rep
            st.success("Loaded synthetic login logs (with simulated burst).")
        if up_login is not None:
            try:
                df, rep = load_and_validate_csv(up_login, REQUIRED_LOGIN_COLS)
                st.session_state["login_df"] = df
                st.session_state["login_rep"] = rep
            except Exception as exc:
                st.error(f"Login CSV error: {exc}")

    with c_n:
        st.subheader("2. Network Flow Logs (CSV)")
        up_net = st.file_uploader("Upload Network CSV", type=["csv"], key="up_net")
        if st.button("Load Synthetic Network Sample", use_container_width=True):
            path = generate_sample_network_logs(SAMPLE_NETWORK_PATH, n_rows=260, seed=DEFAULT_SEED)
            df, rep = load_and_validate_csv(path, REQUIRED_NETWORK_COLS)
            st.session_state["net_df"] = df
            st.session_state["net_rep"] = rep
            st.success("Loaded synthetic network logs (with injected anomalies).")
        if up_net is not None:
            try:
                df, rep = load_and_validate_csv(up_net, REQUIRED_NETWORK_COLS)
                st.session_state["net_df"] = df
                st.session_state["net_rep"] = rep
            except Exception as exc:
                st.error(f"Network CSV error: {exc}")

    login_df = st.session_state.get("login_df")
    net_df = st.session_state.get("net_df")

    if login_df is None and net_df is None:
        st.info("Upload authorized CSV files or click **Load Synthetic Sample** buttons above to begin triage.")
        return

    # Run Detectors
    login_alerts = detect_login_threats(login_df, fail_threshold, window_min) if login_df is not None else pd.DataFrame()
    scored_net, net_alerts = (
        detect_network_anomalies(net_df, contamination=contamination, random_state=DEFAULT_SEED)
        if net_df is not None
        else (pd.DataFrame(), pd.DataFrame())
    )
    all_alerts = combine_alerts(login_alerts, net_alerts)

    total_records = (len(login_df) if login_df is not None else 0) + (len(net_df) if net_df is not None else 0)
    high_count = int((all_alerts["severity"] == "High").sum()) if not all_alerts.empty else 0
    flagged_pct = (len(all_alerts) / total_records * 100) if total_records > 0 else 0.0

    st.markdown("---")
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Records Analyzed", f"{total_records:,}")
    k2.metric("Total Alerts", f"{len(all_alerts):,}")
    k3.metric("High-Severity Alerts", f"{high_count:,}")
    k4.metric("Flagged Ratio", f"{flagged_pct:.2f}%")

    tab_alerts, tab_login, tab_net = st.tabs(
        ["🚨 Unified Alerts & Export", "🔐 Login Activity", "🌐 Network Anomalies"]
    )

    with tab_alerts:
        if all_alerts.empty:
            st.success("No alerts triggered under the current thresholds.")
        else:
            f1, f2 = st.columns(2)
            sev_filter = f1.multiselect("Filter Severity", ["High", "Medium", "Low"], default=["High", "Medium", "Low"])
            det_filter = f2.multiselect(
                "Filter Detector",
                sorted(all_alerts["detection_type"].unique().tolist()),
                default=sorted(all_alerts["detection_type"].unique().tolist()),
            )
            filtered = all_alerts[
                all_alerts["severity"].isin(sev_filter) & all_alerts["detection_type"].isin(det_filter)
            ]
            st.dataframe(filtered, use_container_width=True)
            st.download_button(
                "Export Sanitized Alerts CSV",
                data=alerts_to_csv_bytes(filtered),
                file_name="sanitized_threat_alerts.csv",
                mime="text/csv",
            )

    with tab_login:
        if login_df is None or login_df.empty:
            st.info("Load a login dataset to view authentication trends.")
        else:
            st.caption(f"Validation Report: {st.session_state.get('login_rep')}")
            trend = (
                login_df.assign(hour=login_df["timestamp"].dt.floor("h"))
                .groupby(["hour", "status"])
                .size()
                .reset_index(name="count")
            )
            fig_l = px.line(
                trend,
                x="hour",
                y="count",
                color="status",
                title="Hourly Login Events by Status",
                color_discrete_map={"success": "#10B981", "failed": "#F43F5E"},
                template="plotly_dark",
            )
            fig_l.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(12,20,36,0.5)")
            st.plotly_chart(fig_l, use_container_width=True)

    with tab_net:
        if scored_net.empty:
            st.info("Load a network flow dataset to view anomaly scores.")
        else:
            st.caption(f"Validation Report: {st.session_state.get('net_rep')}")
            fig_n = px.scatter(
                scored_net,
                x="bytes_in",
                y="bytes_out",
                color="anomaly_flag",
                size="anomaly_score".replace("anomaly_score", "duration"),
                hover_data=["timestamp", "anomaly_score", "protocol"],
                title="Network Traffic: Bytes In vs Bytes Out (Anomalies Highlighted)",
                color_discrete_map={False: "#10B981", True: "#F43F5E"},
                template="plotly_dark",
            )
            fig_n.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(12,20,36,0.5)")
            st.plotly_chart(fig_n, use_container_width=True)

    st.caption(
        "Responsible-use notice: Identifiers (user IDs & IP addresses) are masked in alerts and exports. "
        "This tool is read-only and does not perform live packet capture, scanning, or automatic account blocking."
    )


if __name__ == "__main__":
    main()