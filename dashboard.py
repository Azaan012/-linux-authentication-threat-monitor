import json
import os
from datetime import datetime
import streamlit as st
import pandas as pd
from collections import Counter

st.set_page_config(
    page_title="M.Azan SOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ M.AZAN | SOC DASHBOARD")
col1, col2 = st.columns([3, 1])

with col1:
    st.caption("Linux Authentication Threat Monitor")

with col2:
    if st.button("🔄 Refresh Dashboard"):
        st.rerun()
st.caption("Linux Authentication Threat Monitor")

failed_ips = Counter()
successful = 0

with open("auth.log", "r") as file:
    for line in file:
        if "Failed password" in line:
            ip = line.split("from ")[-1].strip()
            failed_ips[ip] += 1
        elif "Accepted password" in line:
            successful += 1

total_failed = sum(failed_ips.values())
high = sum(1 for n in failed_ips.values() if n >= 5)
medium = sum(1 for n in failed_ips.values() if 3 <= n < 5)
low = sum(1 for n in failed_ips.values() if n < 3)

c1, c2, c3, c4 = st.columns(4)

c1.metric("Successful Logins", successful)
c2.metric("Failed Attempts", total_failed)
c3.metric("High Risk IPs", high)
c4.metric("Medium Risk IPs", medium)

st.divider()

st.subheader("📊 IP Risk Analysis")

data = []

for ip, count in failed_ips.items():
    risk = "HIGH" if count >= 5 else "MEDIUM" if count >= 3 else "LOW"
    data.append({
        "IP Address": ip,
        "Failed Attempts": count,
        "Risk Level": risk
    })

df = pd.DataFrame(data)

st.dataframe(df, use_container_width=True)

st.subheader("📈 Failed Login Attempts")
st.bar_chart(df.set_index("IP Address")["Failed Attempts"])

st.subheader("🚨 Security Alerts")

for _, row in df.iterrows():
    if row["Risk Level"] == "HIGH":
        st.error(f"HIGH RISK: {row['IP Address']} - {row['Failed Attempts']} attempts")
    elif row["Risk Level"] == "MEDIUM":
        st.warning(f"MEDIUM RISK: {row['IP Address']}")
    else:
        st.success(f"LOW RISK: {row['IP Address']}")

st.caption("M.Azan | Python • Linux • Cybersecurity")
st.divider()

st.subheader("🔎 SOC Investigation Panel")

selected_risk = st.selectbox(
    "Filter by Risk Level",
    ["ALL", "HIGH", "MEDIUM", "LOW"]
)

if selected_risk == "ALL":
    filtered_df = df
else:
    filtered_df = df[df["Risk Level"] == selected_risk]

st.dataframe(filtered_df, use_container_width=True)

st.subheader("📥 Export Investigation Report")

csv_data = filtered_df.to_csv(index=False)

st.download_button(
    label="Download CSV Report",
    data=csv_data,
    file_name="soc_investigation_report.csv",
    mime="text/csv"
)

st.subheader("🕒 Authentication Event Timeline")

events = []

with open("auth.log", "r") as file:
    for line in file:
        parts = line.split()

        if len(parts) < 4:
            continue

        timestamp = " ".join(parts[:3])

        if "Failed password" in line:
            event_type = "FAILED"
        elif "Accepted password" in line:
            event_type = "SUCCESS"
        else:
            continue

        ip = line.split("from ")[-1].strip()

        events.append({
            "Time": timestamp,
            "Event": event_type,
            "IP Address": ip
        })

events_df = pd.DataFrame(events)

if not events_df.empty:
    event_filter = st.selectbox(
        "Filter Events",
        ["ALL", "FAILED", "SUCCESS"]
    )

    if event_filter != "ALL":
        events_df = events_df[
            events_df["Event"] == event_filter
        ]

    st.dataframe(events_df, use_container_width=True)
else:
    st.info("No authentication events found.")
st.subheader("📋 Automated Threat Summary")

st.write(f"Total unique IPs: {len(failed_ips)}")
st.write(f"High risk IPs: {high}")
st.write(f"Medium risk IPs: {medium}")
st.write(f"Low risk IPs: {low}")

if high > 0:
    st.error("Security status: Investigation required")
else:
    st.success("Security status: No high-risk IP threshold detected")
st.divider()

st.subheader("📦 Complete Investigation Export")

full_csv = df.to_csv(index=False)

st.download_button(
    "Download Full SOC Report",
    data=full_csv,
    file_name="complete_soc_report.csv",
    mime="text/csv"
)
st.divider()

st.header("📊 SECURITY ANALYTICS")

# Login comparison
st.subheader("Login Activity")

login_data = pd.DataFrame({
    "Login Type": ["Failed", "Successful"],
    "Count": [total_failed, successful]
})

st.bar_chart(
    login_data.set_index("Login Type")
)

# Risk distribution
st.subheader("Risk Distribution")

risk_data = pd.DataFrame({
    "Risk Level": ["HIGH", "MEDIUM", "LOW"],
    "IP Count": [high, medium, low]
})

st.bar_chart(
    risk_data.set_index("Risk Level")
)

# Top IPs
st.subheader("Top Failed Login IPs")

top_ips = pd.DataFrame(
    failed_ips.most_common(),
    columns=["IP Address", "Failed Attempts"]
)

st.bar_chart(
    top_ips.set_index("IP Address")
)
st.divider()

st.header("🚨 INCIDENT MANAGEMENT")

INCIDENT_FILE = "incidents.json"

if os.path.exists(INCIDENT_FILE):
    with open(INCIDENT_FILE, "r") as file:
        incidents = json.load(file)
else:
    incidents = []

st.subheader("Create New Incident")

available_ips = list(failed_ips.keys())

if available_ips:
    incident_ip = st.selectbox(
        "Select suspicious IP",
        available_ips
    )

    incident_note = st.text_input(
        "Investigation notes",
        placeholder="Example: Multiple failed login attempts"
    )

    if st.button("Create Incident"):
        incidents.append({
            "IP": incident_ip,
            "Note": incident_note,
            "Status": "OPEN"
        })

        with open(INCIDENT_FILE, "w") as file:
            json.dump(incidents, file, indent=4)

        st.success("Incident created!")
        st.rerun()

st.subheader("Incident Register")

for i, incident in enumerate(incidents):
    st.write(f"IP: {incident['IP']}")
    st.write(f"Note: {incident['Note']}")

    new_status = st.selectbox(
        f"Status for incident {i + 1}",
        ["OPEN", "INVESTIGATING", "RESOLVED"],
        index=[
            "OPEN",
            "INVESTIGATING",
            "RESOLVED"
        ].index(incident["Status"]),
        key=f"incident_{i}"
    )

    incidents[i]["Status"] = new_status

with open(INCIDENT_FILE, "w") as file:
    json.dump(incidents, file, indent=4)
