import streamlit as st
import pandas as pd
from detection_engine import analyze_logs

# =========================================================
# PAGE CONFIG
# =========================================================

st.set_page_config(
    page_title="Sentinel SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# =========================================================
# DARK SOC THEME
# =========================================================

st.markdown("""
<style>

.stApp {
    background: #0b1120;
}

section[data-testid="stSidebar"] {
    background: #111827;
    border-right: 1px solid #263244;
}

.block-container {
    padding-top: 2rem;
    padding-bottom: 3rem;
    max-width: 1500px;
}

h1, h2, h3 {
    color: #f8fafc !important;
}

p, label {
    color: #cbd5e1 !important;
}

/* Metric cards */

.metric-box {
    background: #111827;
    border: 1px solid #263244;
    border-radius: 12px;
    padding: 18px;
    min-height: 120px;
}

.metric-label {
    color: #94a3b8;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 1px;
}

.metric-number {
    color: #f8fafc;
    font-size: 34px;
    font-weight: 700;
    margin-top: 8px;
}

/* Severity text */

.critical {
    color: #f87171 !important;
}

.high {
    color: #fb923c !important;
}

.medium {
    color: #facc15 !important;
}

.low {
    color: #4ade80 !important;
}

/* Section */

.section {
    background: #111827;
    border: 1px solid #263244;
    border-radius: 12px;
    padding: 20px;
    margin-top: 20px;
}

/* Incident cards */

.incident-card {
    background: #111827;
    border: 1px solid #263244;
    border-radius: 10px;
    padding: 16px;
    margin-bottom: 10px;
}

.incident-critical {
    border-left: 4px solid #ef4444;
}

.incident-high {
    border-left: 4px solid #f97316;
}

.incident-medium {
    border-left: 4px solid #eab308;
}

.incident-low {
    border-left: 4px solid #22c55e;
}

.incident-name {
    font-size: 16px;
    font-weight: 700;
    color: #f8fafc;
}

.incident-info {
    color: #94a3b8;
    font-size: 12px;
    margin-top: 6px;
}

/* Status */

.status-online {
    color: #4ade80;
    font-weight: 700;
}

.footer {
    text-align: center;
    color: #64748b;
    padding: 30px;
    font-size: 12px;
}

</style>
""", unsafe_allow_html=True)


# =========================================================
# LOAD DETECTION DATA
# =========================================================

logs, alerts = analyze_logs()

if alerts.empty:
    st.warning("No alerts detected.")
    st.stop()


# =========================================================
# METRICS
# =========================================================

total_events = len(logs)
total_alerts = len(alerts)

critical = len(alerts[alerts["severity"] == "CRITICAL"])
high = len(alerts[alerts["severity"] == "HIGH"])
medium = len(alerts[alerts["severity"] == "MEDIUM"])
low = len(alerts[alerts["severity"] == "LOW"])

expected = len(
    alerts[
        alerts["classification"] == "Expected/Admin Activity"
    ]
)

threats = len(
    alerts[
        alerts["classification"] != "Expected/Admin Activity"
    ]
)


# =========================================================
# HEADER
# =========================================================

title_col, status_col = st.columns([5, 1])

with title_col:

    st.title("🛡️ SENTINEL SOC")

    st.caption(
        "Security Operations & Alert Monitoring Platform"
    )

with status_col:

    st.markdown(
        "<p class='status-online'>● SYSTEM ONLINE</p>",
        unsafe_allow_html=True
    )


# =========================================================
# SIDEBAR
# =========================================================

with st.sidebar:

    st.header("🛡️ SOC Controls")

    st.divider()

    st.subheader("Alert Filters")

    severity_options = sorted(
        alerts["severity"].unique()
    )

    selected_severity = st.multiselect(
        "Severity",
        severity_options,
        default=severity_options
    )

    attack_options = sorted(
        alerts["alert_type"].unique()
    )

    selected_attacks = st.multiselect(
        "Attack Type",
        attack_options,
        default=attack_options
    )

    st.divider()

    st.subheader("Detection Engine")

    st.success("● ONLINE")

    st.caption(
        "Python + Pandas Detection Engine"
    )

    st.divider()

    st.subheader("Environment")

    st.write("Mode: Simulation")
    st.write("Data: security_logs.csv")
    st.write("Rules: 6")


# =========================================================
# FILTER ALERTS
# =========================================================

filtered = alerts[
    alerts["severity"].isin(selected_severity)
    &
    alerts["alert_type"].isin(selected_attacks)
]


# =========================================================
# TOP METRICS
# =========================================================

m1, m2, m3, m4, m5 = st.columns(5)

with m1:

    st.markdown(
        f"""
        <div class="metric-box">
            <div class="metric-label">LOG EVENTS</div>
            <div class="metric-number">{total_events}</div>
        </div>
        """,
        unsafe_allow_html=True
    )

with m2:

    st.markdown(
        f"""
        <div class="metric-box">
            <div class="metric-label">ALERTS</div>
            <div class="metric-number">{total_alerts}</div>
        </div>
        """,
        unsafe_allow_html=True
    )

with m3:

    st.markdown(
        f"""
        <div class="metric-box">
            <div class="metric-label">CRITICAL</div>
            <div class="metric-number critical">{critical}</div>
        </div>
        """,
        unsafe_allow_html=True
    )

with m4:

    st.markdown(
        f"""
        <div class="metric-box">
            <div class="metric-label">HIGH</div>
            <div class="metric-number high">{high}</div>
        </div>
        """,
        unsafe_allow_html=True
    )

with m5:

    st.markdown(
        f"""
        <div class="metric-box">
            <div class="metric-label">EXPECTED</div>
            <div class="metric-number low">{expected}</div>
        </div>
        """,
        unsafe_allow_html=True
    )


# =========================================================
# THREAT OVERVIEW
# =========================================================

st.subheader("Threat Overview")

chart1, chart2 = st.columns(2)

with chart1:

    st.markdown("#### 🎯 Attack Activity")

    attack_counts = filtered[
        filtered["classification"]
        != "Expected/Admin Activity"
    ]["alert_type"].value_counts()

    if not attack_counts.empty:

        st.bar_chart(
            attack_counts,
            height=300
        )

with chart2:

    st.markdown("#### 🚨 Severity Distribution")

    severity_counts = filtered[
        "severity"
    ].value_counts()

    st.bar_chart(
        severity_counts,
        height=300
    )


# =========================================================
# RISK INTELLIGENCE
# =========================================================

st.subheader("Risk Intelligence")

risk_data = filtered[
    ["alert_type", "risk_score"]
].set_index("alert_type")

st.bar_chart(
    risk_data,
    height=300
)


# # =========================================================
# INCIDENT MANAGEMENT
# =========================================================

st.subheader("🚨 Incident Management")

# Create session state for incident statuses
if "incident_status" not in st.session_state:
    st.session_state.incident_status = {}

# Remove statuses for alerts that no longer exist
valid_incidents = set(alerts["rule_id"].astype(str))

st.session_state.incident_status = {
    key: value
    for key, value in st.session_state.incident_status.items()
    if key in valid_incidents
}

investigations = filtered[
    filtered["classification"] != "Expected/Admin Activity"
].sort_values(
    "risk_score",
    ascending=False
)

if investigations.empty:

    st.success(
        "No active threats match the selected filters."
    )

else:

    for index, alert in investigations.iterrows():

        # Create a unique ID for the incident
        incident_id = (
            f"{alert['rule_id']}-"
            f"{alert['username']}-"
            f"{alert['source_ip']}"
        )

        # Default status
        current_status = st.session_state.incident_status.get(
            incident_id,
            "NEW"
        )

        with st.container(border=True):

            # ---------------------------------------------
            # Incident header
            # ---------------------------------------------

            col1, col2, col3 = st.columns(
                [4, 1, 2]
            )

            with col1:

                if alert["severity"] == "CRITICAL":
                    icon = "🔴"
                elif alert["severity"] == "HIGH":
                    icon = "🟠"
                elif alert["severity"] == "MEDIUM":
                    icon = "🟡"
                else:
                    icon = "🟢"

                st.markdown(
                    f"### {icon} {alert['alert_type']}"
                )

            with col2:

                st.metric(
                    "Risk",
                    alert["risk_score"]
                )

            with col3:

                new_status = st.selectbox(
                    "Status",
                    [
                        "NEW",
                        "INVESTIGATING",
                        "RESOLVED"
                    ],
                    index=[
                        "NEW",
                        "INVESTIGATING",
                        "RESOLVED"
                    ].index(current_status),
                    key=f"status_{incident_id}"
                )

                st.session_state.incident_status[
                    incident_id
                ] = new_status

            # ---------------------------------------------
            # Incident details
            # ---------------------------------------------

            st.caption(
                f"Severity: {alert['severity']}  |  "
                f"Rule: {alert['rule_id']}  |  "
                f"User: {alert['username']}  |  "
                f"Source IP: {alert['source_ip']}"
            )

            st.write(
                f"**Detection:** {alert['reason']}"
            )

            # ---------------------------------------------
            # Status message
            # ---------------------------------------------

            if new_status == "NEW":

                st.info(
                    "🆕 New incident — requires analyst review."
                )

            elif new_status == "INVESTIGATING":

                st.warning(
                    "🔍 Investigation in progress."
                )

            elif new_status == "RESOLVED":

                st.success(
                    "✅ Incident resolved."
                )

# =========================================================
# NOISE REDUCTION
# =========================================================

st.subheader("🎯 Alert Noise Reduction")

n1, n2, n3 = st.columns(3)

with n1:

    st.metric(
        "Raw Security Events",
        total_events
    )

with n2:

    st.metric(
        "Detection Alerts",
        total_alerts
    )

with n3:

    st.metric(
        "Actionable Threats",
        threats
    )

st.info(
    "Trusted IPs and approved administrator activity "
    "are identified and assigned lower risk to reduce "
    "unnecessary analyst alerts."
)


# =========================================================
# ALERT INVESTIGATION TABLE
# =========================================================

st.subheader("🔎 Alert Investigation Table")

display_columns = [
    "timestamp",
    "rule_id",
    "username",
    "source_ip",
    "alert_type",
    "severity",
    "risk_score",
    "classification",
    "reason"
]

st.dataframe(
    filtered[display_columns],
    use_container_width=True,
    hide_index=True
)


# =========================================================
# MITRE ATT&CK
# =========================================================

st.subheader("🎯 MITRE ATT&CK Mapping")

mitre = pd.DataFrame({

    "Detection": [
        "Brute Force",
        "Password Spraying",
        "After-Hours Login",
        "Suspicious PowerShell",
        "Privilege Escalation",
        "Suspicious Process"
    ],

    "Technique": [
        "T1110",
        "T1110.003",
        "T1078",
        "T1059.001",
        "T1068",
        "T1059"
    ],

    "Tactic": [
        "Credential Access",
        "Credential Access",
        "Defense Evasion",
        "Execution",
        "Privilege Escalation",
        "Execution"
    ]
})

st.dataframe(
    mitre,
    use_container_width=True,
    hide_index=True
)


# =========================================================
# DETECTION RULES
# =========================================================

st.subheader("🧠 Detection Rules")

rules = pd.DataFrame({

    "Rule ID": [
        "BRUTE-001",
        "SPRAY-001",
        "AUTH-002",
        "PS-001",
        "PRIV-001",
        "MAL-001"
    ],

    "Detection": [
        "5+ failed logins within 5 minutes",
        "Multiple accounts targeted from one IP",
        "Successful login outside business hours",
        "Suspicious PowerShell execution",
        "User added to privileged group",
        "Suspicious executable/process"
    ],

    "Risk": [
        "High / Critical",
        "High",
        "Medium",
        "High",
        "Critical",
        "High"
    ]
})

st.dataframe(
    rules,
    use_container_width=True,
    hide_index=True
)


# =========================================================
# FOOTER
# =========================================================

st.markdown(
    """
    <div class="footer">
        SENTINEL SOC • SIEM Alert Noise Reduction Project
        <br>
        Python • Pandas • Streamlit • Detection Engineering
    </div>
    """,
    unsafe_allow_html=True
)