import streamlit as st
import pandas as pd
from detection_engine import analyze_logs

st.set_page_config(page_title="SIEM Alert Noise Reduction", layout="wide")
st.title("🛡️ SIEM Alert Noise Reduction")
st.caption("Beginner portfolio project: detecting suspicious authentication activity and reducing expected/admin noise.")

logs, alerts = analyze_logs()

raw_failed = logs[logs["result"].eq("failed")]
raw_alert_estimate = len(raw_failed)

if alerts.empty:
    st.warning("No alerts detected.")
    st.stop()

expected = alerts[alerts["classification"].eq("Expected/Admin Activity")]
true_alerts = alerts[alerts["classification"].eq("Potential Brute Force")]

reduction = ((len(alerts) - len(true_alerts)) / len(alerts) * 100) if len(alerts) else 0

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Log Events", len(logs))
c2.metric("Detected Alert Groups", len(alerts))
c3.metric("High-Risk Alerts", len(true_alerts))
c4.metric("Noise Reduced", f"{reduction:.1f}%")

st.subheader("Alert Summary")
summary = alerts["severity"].value_counts().rename_axis("Severity").reset_index(name="Count")
st.bar_chart(summary.set_index("Severity"))

st.subheader("Alerts")
st.dataframe(alerts, use_container_width=True)

st.subheader("What the project is doing")
st.markdown("""
- **5+ failed logins within 5 minutes** → suspicious authentication pattern.
- **Successful login after failures** → increases risk.
- **Trusted IP/admin activity** → treated as expected activity when appropriate.
- Alerts receive a **risk score** and severity.
""")
