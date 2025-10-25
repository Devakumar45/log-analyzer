# analyzer.py
import re
import sqlite3
import os
from datetime import datetime
from collections import defaultdict, Counter
import pandas as pd

DB_FILE = "logs.db"

# --- Storage layer (simple SQLite) ---
def init_db(db_file=DB_FILE):
    conn = sqlite3.connect(db_file, check_same_thread=False)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            host TEXT,
            service TEXT,
            message TEXT,
            src_ip TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT,
            alert_type TEXT,
            description TEXT,
            related_ip TEXT
        )
    """)
    conn.commit()
    return conn

def save_event(conn, timestamp, host, service, message, src_ip):
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO events (timestamp, host, service, message, src_ip) VALUES (?, ?, ?, ?, ?)",
        (timestamp, host, service, message, src_ip)
    )
    conn.commit()

def save_alert(conn, alert_type, description, related_ip=None):
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO alerts (ts, alert_type, description, related_ip) VALUES (?, ?, ?, ?)",
        (datetime.utcnow().isoformat(), alert_type, description, related_ip)
    )
    conn.commit()

def fetch_events_df(conn, limit=1000):
    df = pd.read_sql_query("SELECT * FROM events ORDER BY id DESC LIMIT ?", conn, params=(limit,))
    return df

def fetch_alerts_df(conn, limit=1000):
    df = pd.read_sql_query("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", conn, params=(limit,))
    return df

# --- Log parsing helpers ---
IP_RE = re.compile(r'(\d{1,3}(?:\.\d{1,3}){3})')

def extract_ip(text):
    m = IP_RE.search(text)
    return m.group(1) if m else None

def parse_syslog_line(line):
    """
    Very lightweight syslog parser: returns (timestamp, host, service, message)
    Supports common unix syslog formats like:
      "Oct  9 12:34:56 hostname sshd[1234]: Failed password for invalid user root from 1.2.3.4 port 22 ssh2"
    Falls back to best-effort.
    """
    line = line.strip()
    # try RFC 3164 month-day time host ...
    try:
        parts = line.split()
        # month day time
        if len(parts) > 4 and re.match(r'^[A-Za-z]{3}$', parts[0]) and re.match(r'\d{2}:\d{2}:\d{2}', parts[2]):
            month = parts[0]
            day = parts[1]
            time_str = parts[2]
            host = parts[3]
            rest = " ".join(parts[4:])
            # timestamp year guessing: use current year
            ts = f"{month} {day} {time_str} {datetime.utcnow().year}"
            try:
                timestamp = datetime.strptime(ts, "%b %d %H:%M:%S %Y").isoformat()
            except Exception:
                timestamp = datetime.utcnow().isoformat()
            # split service and message
            if ":" in rest:
                svc, msg = rest.split(":", 1)
                service = svc.strip()
                message = msg.strip()
            else:
                service = ""
                message = rest
            return timestamp, host, service, message
    except Exception:
        pass

    # fallback: minimal parse
    return datetime.utcnow().isoformat(), "", "", line

# --- Detection engine (rule-based) ---
class Detector:
    def __init__(self, conn=None, brute_threshold=5, brute_window_seconds=120, blacklist=None):
        self.conn = conn
        self.brute_threshold = brute_threshold
        self.brute_window_seconds = brute_window_seconds
        self.blacklist = set(blacklist or [])
        # in-memory state to detect quick brute force attempts (ip -> list of timestamps)
        self._failed_login_times = defaultdict(list)

    def process_event(self, timestamp_iso, host, service, message):
        # store event
        src_ip = extract_ip(message)
        if self.conn:
            save_event(self.conn, timestamp_iso, host, service, message, src_ip)
        alerts = []
        # Rule: failed password / authentication failure -> count per IP
        msg_lower = message.lower()
        if "failed password" in msg_lower or "authentication failure" in msg_lower or "failed login" in msg_lower:
            # add timestamp
            try:
                ts = datetime.fromisoformat(timestamp_iso)
            except Exception:
                ts = datetime.utcnow()
            if src_ip:
                self._failed_login_times[src_ip].append(ts)
                # prune older than window
                window_start = ts.timestamp() - self.brute_window_seconds
                self._failed_login_times[src_ip] = [t for t in self._failed_login_times[src_ip] if t.timestamp() >= window_start]
                count = len(self._failed_login_times[src_ip])
                if count >= self.brute_threshold:
                    desc = f"Possible brute-force: {count} failed logins within {self.brute_window_seconds}s from {src_ip}"
                    alerts.append(("Brute-force", desc, src_ip))
                    if self.conn:
                        save_alert(self.conn, "Brute-force", desc, src_ip)
        # Rule: access from blacklisted IPs
        if src_ip and src_ip in self.blacklist:
            desc = f"Access from blacklisted IP {src_ip}. Message: {message[:200]}"
            alerts.append(("Blacklisted IP", desc, src_ip))
            if self.conn:
                save_alert(self.conn, "Blacklisted IP", desc, src_ip)
        # Rule: suspicious repeated 'authentication success' by unexpected users? (simple)
        if "invalid user" in msg_lower and src_ip:
            desc = f"Attempted login with invalid user from {src_ip}. Message: {message[:200]}"
            alerts.append(("Invalid User", desc, src_ip))
            if self.conn:
                save_alert(self.conn, "Invalid User", desc, src_ip)

        return alerts

    def bulk_detect_from_lines(self, lines, save_to_db=True):
        all_alerts = []
        for line in lines:
            timestamp, host, service, message = parse_syslog_line(line)
            alerts = self.process_event(timestamp, host, service, message)
            all_alerts.extend(alerts)
        return all_alerts

    def top_ips(self, conn=None, top_n=10):
        # read events from DB if available; else use in-memory
        if conn:
            df = fetch_events_df(conn, limit=10000)
            if df.empty:
                return []
            counts = df['src_ip'].dropna().value_counts().head(top_n)
            return list(counts.items())
        return []

# Example blacklist loader
def load_blacklist(path):
    if not path or not os.path.exists(path):
        return []
    with open(path, "r") as f:
        return [l.strip() for l in f if l.strip() and not l.startswith("#")]
