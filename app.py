# app.py
import streamlit as st
import pandas as pd
from analyzer import init_db, Detector, parse_syslog_line, load_blacklist, fetch_events_df, fetch_alerts_df, DB_FILE
import io
import matplotlib.pyplot as plt
from datetime import datetime
import os

st.set_page_config(page_title="Log Analyzer for Intrusion Detection", layout="wide")

# Init DB and Detector
conn = init_db(DB_FILE)
blacklist = load_blacklist("blacklist.txt")  # optional file in project dir
detector = Detector(conn=conn, brute_threshold=5, brute_window_seconds=120, blacklist=blacklist)

st.title("🔎 Log Analyzer for Intrusion Detection — Web GUI")
st.write("Upload system / application logs (syslog, auth.log, or plain text). The system parses logs, detects suspicious activity, and shows alerts & charts.")

# Sidebar controls
st.sidebar.header("Configuration")
brute_threshold = st.sidebar.number_input("Brute-force threshold (attempts)", value=5, min_value=1, max_value=100, step=1)
brute_window = st.sidebar.number_input("Brute-force window (seconds)", value=120, min_value=10, max_value=3600, step=10)
detector.brute_threshold = brute_threshold
detector.brute_window_seconds = brute_window

if os.path.exists("blacklist.txt"):
    st.sidebar.success("Loaded blacklist.txt")
else:
    st.sidebar.info("Create 'blacklist.txt' in project folder to auto-load blacklisted IPs.")

# File upload
uploaded_file = st.file_uploader("Upload log file", type=["log", "txt", "syslog"])
if uploaded_file:
    bytes_data = uploaded_file.read()
    try:
        text = bytes_data.decode("utf-8", errors="replace")
    except:
        text = bytes_data.decode("latin-1", errors="replace")
    lines = [l for l in text.splitlines() if l.strip()]
    st.success(f"Loaded {len(lines)} log lines")
    if st.button("Parse & Analyze"):
        with st.spinner("Parsing and running detection..."):
            alerts = detector.bulk_detect_from_lines(lines)
        st.success(f"Analysis complete — {len(alerts)} alerts detected (may include duplicates).")
        # show alerts
        if alerts:
            st.subheader("Alerts")
            alert_rows = [{"type": a[0], "description": a[1], "ip": a[2]} for a in alerts]
            df_alerts = pd.DataFrame(alert_rows)
            st.dataframe(df_alerts)
            for a in alert_rows:
                # show immediate UI notices
                st.warning(f"{a['type']}: {a['description']}")
        else:
            st.info("No alerts generated from this upload.")

# Show events and alerts from DB
st.markdown("---")
st.subheader("Stored Events (recent)")
events_df = fetch_events_df(conn, limit=500)
if not events_df.empty:
    st.dataframe(events_df[['id','timestamp','host','service','src_ip','message']].rename(columns={'src_ip':'source_ip'}))
else:
    st.info("No events stored yet. Upload logs to populate.")

st.subheader("Stored Alerts (recent)")
alerts_df = fetch_alerts_df(conn, limit=200)
if not alerts_df.empty:
    st.dataframe(alerts_df)
else:
    st.info("No alerts stored yet.")

# Charts / Visualizations
st.markdown("---")
st.subheader("Visualizations")
col1, col2 = st.columns(2)

with col1:
    st.markdown("**Top Source IPs**")
    top_ips = detector.top_ips(conn, top_n=10)
    if top_ips:
        ips, counts = zip(*top_ips)
        fig1, ax1 = plt.subplots()
        ax1.bar(range(len(ips)), counts)
        ax1.set_xticks(range(len(ips)))
        ax1.set_xticklabels(ips, rotation=45, ha='right')
        ax1.set_ylabel("Events")
        ax1.set_title("Top Source IPs")
        st.pyplot(fig1)
    else:
        st.info("No IP data available.")

with col2:
    st.markdown("**Alerts by Type (recent)**")
    if not alerts_df.empty:
        type_counts = alerts_df['alert_type'].value_counts()
        fig2, ax2 = plt.subplots()
        ax2.pie(type_counts, labels=type_counts.index, autopct='%1.1f%%', startangle=140)
        ax2.axis('equal')
        st.pyplot(fig2)
    else:
        st.info("No alert data to chart.")

# Export / Reports
st.markdown("---")
st.subheader("Export & Reports")
if not events_df.empty:
    csv = events_df.to_csv(index=False).encode('utf-8')
    st.download_button("Download events CSV", data=csv, file_name="events.csv", mime="text/csv")
if not alerts_df.empty:
    csv2 = alerts_df.to_csv(index=False).encode('utf-8')
    st.download_button("Download alerts CSV", data=csv2, file_name="alerts.csv", mime="text/csv")

# Simple text report generation
if st.button("Generate Summary Report (text)"):
    ecount = len(events_df)
    acount = len(alerts_df)
    uniq_ips = events_df['src_ip'].nunique() if not events_df.empty else 0
    top = detector.top_ips(conn, top_n=5)
    lines = [
        f"Log Analyzer Summary Report",
        f"Generated: {datetime.utcnow().isoformat()} UTC",
        f"Total events stored: {ecount}",
        f"Total alerts stored: {acount}",
        f"Unique source IPs: {uniq_ips}",
        "Top IPs:"
    ]
    for ip, c in top:
        lines.append(f"  - {ip}: {c} events")
    report_text = "\n".join(lines)
    st.code(report_text)
    st.download_button("Download report.txt", report_text, file_name="report.txt", mime="text/plain")

st.markdown("---")
st.caption("Project: Log Analyzer for Intrusion Detection — Streamlit web GUI. Use Ctrl+C in terminal to stop the app.")
