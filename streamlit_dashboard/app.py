#!/usr/bin/env python3
"""
Integrated Network Security Framework — Streamlit Dashboard
Phase 4: Live Monitoring & Evaluation Dashboard

MSc Information Technology — Research Project
Design and Prototype Implementation of an Integrated Network Security Framework
Using Firewalls, VLANs, and IDS/IPS for Enterprise Environments

Usage:
    streamlit run app.py --server.port 8501 --server.address 0.0.0.0

Requires:
    pip install streamlit pandas plotly watchdog
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import os
import re
import glob
from datetime import datetime, timedelta
from collections import Counter, defaultdict
import time

# ─────────────────────────────────────────────────────────────────────────────
# PAGE CONFIG
# ─────────────────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Network Security Framework Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ─────────────────────────────────────────────────────────────────────────────
# STYLING
# ─────────────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
    .main-header {
        font-size: 2rem;
        font-weight: 700;
        color: #1f77b4;
        text-align: center;
        padding: 0.5rem 0;
        border-bottom: 3px solid #1f77b4;
        margin-bottom: 1rem;
    }
    .metric-card {
        background: linear-gradient(135deg, #eaf4ff 0%, #f8fbff 100%);
        padding: 1rem;
        border-radius: 10px;
        color: #111827;
        text-align: center;
        border: 1px solid #dbeafe;
    }
    .alert-critical { color: #ff4b4b; font-weight: bold; }
    .alert-warning  { color: #ffa500; font-weight: bold; }
    .alert-info     { color: #1f77b4; }
    .stMetric {
        background-color: #f0f2f6;
        padding: 10px;
        border-radius: 8px;
    }

    /* Force readable metric text regardless of Streamlit theme */
    [data-testid="metric-container"] {
        background-color: #f0f2f6 !important;
        border: 1px solid #dbeafe !important;
        border-radius: 8px !important;
        padding: 10px !important;
    }
    [data-testid="stMetricLabel"],
    [data-testid="stMetricLabel"] * {
        color: #111827 !important;
    }
    [data-testid="stMetricValue"],
    [data-testid="stMetricValue"] * {
        color: #111827 !important;
    }
    [data-testid="stMetricDelta"],
    [data-testid="stMetricDelta"] * {
        color: #111827 !important;
    }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# CONSTANTS — YOUR NETWORK
# ─────────────────────────────────────────────────────────────────────────────
VLANS = {
    "VLAN_10_Management":   {"subnet": "192.168.10.0/24",  "gateway": "192.168.10.1",  "color": "#2ecc71"},
    "VLAN_20_Finance":      {"subnet": "192.168.20.0/24",  "gateway": "192.168.20.1",  "color": "#3498db"},
    "VLAN_30_HR":           {"subnet": "192.168.30.0/24",  "gateway": "192.168.30.1",  "color": "#9b59b6"},
    "VLAN_40_Engineering":  {"subnet": "192.168.40.0/24",  "gateway": "192.168.40.1",  "color": "#e67e22"},
    "VLAN_50_DMZ":          {"subnet": "192.168.50.0/24",  "gateway": "192.168.50.1",  "color": "#e74c3c"},
    "VLAN_100_LabMgmt":     {"subnet": "192.168.100.0/24", "gateway": "192.168.100.1", "color": "#1abc9c"},
    "VLAN_200_Attacker":    {"subnet": "192.168.200.0/24", "gateway": "192.168.200.1", "color": "#c0392b"},
}

ATTACKER_IP = "192.168.200.50"

SNORT_SIDS = {
    1000001: "SYN Port Scan",
    1000002: "FIN Stealth Scan",
    1000003: "SYN Flood DoS",
    1000004: "ICMP Flood DoS",
    1000005: "SSH Brute Force",
    1000006: "FTP Brute Force",
    1000007: "VLAN Hopping",
    1000008: "Telnet Brute Force",
}

# Primary custom-rule SID for each attack in the test plan.
# NOTE: rule SIDs were assigned in rule-authoring order (1000007 = VLAN Hopping,
# 1000008 = Telnet), which is REVERSED relative to the attack-execution order
# (attack 7 = Telnet brute force, attack 8 = VLAN Hopping). So for attacks 7 & 8
# the primary SID is not 1000000 + N.
ATTACK_SIDS = {i: 1000000 + i for i in range(1, 9)}
ATTACK_SIDS[7] = 1000008   # Telnet Brute Force
ATTACK_SIDS[8] = 1000007   # VLAN Hopping

CONFIG_NAMES = {
    1: "Config 1 — Full Framework (FW + VLAN + IDS)",
    2: "Config 2 — Firewall Only (No IDS)",
    3: "Config 3 — IDS Only (No FW Rules)",
    4: "Config 4 — VLAN Only (No FW, No IDS)",
    5: "Config 5 — Baseline (No Security)",
}

INTERFACE_TO_VLAN = {
    "vtnet1.10":  "VLAN_10_Management",
    "vtnet1.20":  "VLAN_20_Finance",
    "vtnet1.30":  "VLAN_30_HR",
    "vtnet1.40":  "VLAN_40_Engineering",
    "vtnet1.50":  "VLAN_50_DMZ",
    "vtnet1.100": "VLAN_100_LabMgmt",
    "vtnet1.200": "VLAN_200_Attacker",
    "vtnet1.99":  "VLAN_99_Native",
    "vtnet1":     "LAN_Trunk",
    "vtnet0":     "WAN",
}


# ─────────────────────────────────────────────────────────────────────────────
# LOG PARSERS
# ─────────────────────────────────────────────────────────────────────────────

def parse_filterlog_line(line: str) -> dict | None:
    """
    Parse a single pfSense filterlog line.
    Format: timestamp _gateway filterlog[pid]: rule,,,ruleset,interface,match,pass|block,in|out,4|6,...
    """
    try:
        # Timestamp and message split
        parts = line.split(" filterlog[", 1)
        if len(parts) < 2:
            return None
        timestamp_str = parts[0].strip()
        # Extract ISO timestamp
        ts_match = re.search(r'(\d{4}-\d{2}-\d{2}T[\d:]+[+-]\d{2}:\d{2})', timestamp_str)
        timestamp = ts_match.group(1) if ts_match else timestamp_str

        msg = parts[1].split("]: ", 1)
        if len(msg) < 2:
            return None
        fields = msg[1].split(",")

        if len(fields) < 14:
            return None

        rule_num = fields[0]
        interface = fields[4]
        action = fields[6]      # pass / block
        direction = fields[7]   # in / out
        ip_ver = fields[8]      # 4 or 6

        # Map protocol number to name
        proto_map = {"6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPv6"}
        protocol = ""

        # Extract IPs and ports
        src_ip = ""
        dst_ip = ""
        src_port = ""
        dst_port = ""

        if ip_ver == "4" and len(fields) > 19:
            # pfSense filterlog IPv4 comma-field layout:
            # rule,tag,ip_flags,ip_id,if,reason,action,direction,ver,tos,ecn,ttl,id,offset,flags,
            # proto_num,proto_name,len,src_ip,dst_ip,src_port,dst_port[,tcp_flags,...]
            proto_num = fields[15] if len(fields) > 15 else ""
            protocol = proto_map.get(proto_num)
            if not protocol and len(fields) > 16 and fields[16]:
                protocol = fields[16].upper()
            if protocol:
                src_ip = fields[18]
                dst_ip = fields[19]
                if protocol in ("TCP", "UDP") and len(fields) > 21:
                    src_port = fields[20]
                    dst_port = fields[21]
        elif ip_ver == "6" and len(fields) > 18:
            # pfSense filterlog IPv6 layout (rare in this dataset):
            # ...ver,class,flowlabel,hoplimit,proto_name,len,src_ip,dst_ip,src_port,dst_port,...
            if len(fields) > 14 and fields[13]:
                protocol = fields[13].upper()
            src_ip = fields[17]
            dst_ip = fields[18]
            if protocol in ("TCP", "UDP") and len(fields) > 20:
                src_port = fields[19]
                dst_port = fields[20]

        vlan_name = INTERFACE_TO_VLAN.get(interface, interface)

        return {
            "timestamp": timestamp,
            "rule": rule_num,
            "interface": interface,
            "vlan": vlan_name,
            "action": action,
            "direction": direction,
            "protocol": protocol,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "is_attacker_src": src_ip == ATTACKER_IP,
            "is_attacker_dst": dst_ip == ATTACKER_IP,
        }
    except Exception:
        return None


def parse_snort_alert_line(line: str) -> dict | None:
    """
    Parse a Snort alert line.
    Format: timestamp ,gid,sid,rev,"msg",proto,src_ip,src_port,dst_ip,dst_port,...
    """
    try:
        line = line.strip()
        if not line or line.startswith("#"):
            return None

        # Split timestamp from the rest
        parts = line.split(" ,", 1)
        if len(parts) < 2:
            return None

        timestamp_str = parts[0].strip()
        fields = parts[1].split(",")

        if len(fields) < 6:
            return None

        gid = fields[0].strip()
        sid = int(fields[1].strip())
        rev = fields[2].strip()
        msg = fields[3].strip().strip('"')
        protocol = fields[4].strip()
        src_ip = fields[5].strip() if len(fields) > 5 else ""
        src_port = fields[6].strip() if len(fields) > 6 else ""
        dst_ip = fields[7].strip() if len(fields) > 7 else ""
        dst_port = fields[8].strip() if len(fields) > 8 else ""

        # Map SID to attack name
        attack_name = SNORT_SIDS.get(sid, f"Unknown SID {sid}")

        return {
            "timestamp": timestamp_str,
            "gid": gid,
            "sid": sid,
            "rev": rev,
            "message": msg,
            "attack_type": attack_name,
            "protocol": protocol,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "is_attacker_src": src_ip == ATTACKER_IP,
        }
    except Exception:
        return None


def load_firewall_log(filepath: str) -> pd.DataFrame:
    """Load and parse a pfSense firewall filterlog file."""
    records = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parsed = parse_filterlog_line(line)
            if parsed:
                records.append(parsed)
    df = pd.DataFrame(records)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


def load_snort_log(filepath: str) -> pd.DataFrame:
    """Load and parse a Snort alert log file."""
    records = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parsed = parse_snort_alert_line(line)
            if parsed:
                records.append(parsed)
    df = pd.DataFrame(records)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


def parse_ping_results(filepath: str) -> dict:
    """Parse ping output and extract latency stats."""
    result = {"min": 0, "avg": 0, "max": 0, "mdev": 0, "loss_pct": 100, "packets_sent": 0, "packets_recv": 0}
    try:
        with open(filepath, "r") as f:
            content = f.read()
        # Extract rtt line: rtt min/avg/max/mdev = 0.123/0.456/0.789/0.012 ms
        rtt_match = re.search(r'rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)', content)
        if rtt_match:
            result["min"] = float(rtt_match.group(1))
            result["avg"] = float(rtt_match.group(2))
            result["max"] = float(rtt_match.group(3))
            result["mdev"] = float(rtt_match.group(4))
        # Extract packet loss: 3 packets transmitted, 3 received, 0% packet loss
        loss_match = re.search(r'(\d+) packets transmitted, (\d+) (?:packets )?received,?[\s]*([\d.]+)% packet loss', content)
        if loss_match:
            result["packets_sent"] = int(loss_match.group(1))
            result["packets_recv"] = int(loss_match.group(2))
            result["loss_pct"] = float(loss_match.group(3))
        # Also try simpler format
        loss_match2 = re.search(r'(\d+)% packet loss', content)
        if not rtt_match and loss_match2:
            result["loss_pct"] = float(loss_match2.group(1))
    except Exception:
        pass
    return result


def parse_iperf_results(filepath: str) -> dict:
    """Parse iperf3 output and extract throughput."""
    result = {"sender_bps": 0, "receiver_bps": 0, "sender_display": "0 bits/sec", "receiver_display": "0 bits/sec"}
    try:
        with open(filepath, "r") as f:
            content = f.read()
        # Find the summary line: [ ID] Interval           Transfer     Bitrate
        # The sender/receiver summary lines
        for line in content.split("\n"):
            if "sender" in line.lower() and "bits/sec" in line:
                bps_match = re.search(r'([\d.]+)\s*(K|M|G)?bits/sec', line)
                if bps_match:
                    val = float(bps_match.group(1))
                    unit = bps_match.group(2) or ""
                    multiplier = {"K": 1000, "M": 1000000, "G": 1000000000}.get(unit, 1)
                    result["sender_bps"] = val * multiplier
                    result["sender_display"] = f"{val} {unit}bits/sec"
            if "receiver" in line.lower() and "bits/sec" in line:
                bps_match = re.search(r'([\d.]+)\s*(K|M|G)?bits/sec', line)
                if bps_match:
                    val = float(bps_match.group(1))
                    unit = bps_match.group(2) or ""
                    multiplier = {"K": 1000, "M": 1000000, "G": 1000000000}.get(unit, 1)
                    result["receiver_bps"] = val * multiplier
                    result["receiver_display"] = f"{val} {unit}bits/sec"
    except Exception:
        pass
    return result


# ─────────────────────────────────────────────────────────────────────────────
# SIDEBAR — DATA LOADING
# ─────────────────────────────────────────────────────────────────────────────

def sidebar_data_loader():
    """Sidebar for configuring data paths and loading."""
    st.sidebar.markdown("## 📁 Data Configuration")

    # Default data directory
    default_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
    data_dir = st.sidebar.text_input("Data Directory", value=default_dir, help="Path to the folder containing firewall_logs/, snort_configs/, network_ping/")

    st.sidebar.markdown("---")
    st.sidebar.markdown("### 📂 Expected Folder Structure")
    st.sidebar.code(f"""
{data_dir}/
├── firewall_logs/
│   ├── config1_firewall_filtered.log
│   ├── config2_firewall_filtered.log
│   ├── config3_firewall_filtered.log
│   ├── config4_firewall_filtered.log
│   └── config5_firewall_filtered.log
├── snort_configs/
│   ├── config1_attack1_attack_only.txt
│   ├── config1_attack2_attack_only.txt
│   ├── ... (config1_attack8)
│   └── config3_attack_only.txt
└── network_ping/
    ├── iperf_config1.txt
    ├── iperf_config2.txt
    ├── iperf_config5.txt
    ├── ping_config1_dmz.txt
    ├── ping_config1_finance.txt
    ├── ping_config1_ubuntu.txt
    ├── ... (config2, config5)
    """)

    return data_dir


# ─────────────────────────────────────────────────────────────────────────────
# DATA LOADING FUNCTIONS (cached)
# ─────────────────────────────────────────────────────────────────────────────

@st.cache_data
def load_all_firewall_logs(data_dir: str) -> dict:
    """Load all config firewall logs."""
    logs = {}
    log_dir = os.path.join(data_dir, "firewall_logs")
    if not os.path.isdir(log_dir):
        return logs
    for i in range(1, 6):
        path = os.path.join(log_dir, f"config{i}_firewall_filtered.log")
        if os.path.exists(path):
            logs[i] = load_firewall_log(path)
    return logs


@st.cache_data
def load_all_snort_logs(data_dir: str) -> dict:
    """Load all Snort alert logs."""
    logs = {}
    snort_dir = os.path.join(data_dir, "snort_configs")
    if not os.path.isdir(snort_dir):
        return logs
    # Config 1 — individual attack files
    for atk in range(1, 9):
        path = os.path.join(snort_dir, f"config1_attack{atk}_attack_only.txt")
        if os.path.exists(path):
            logs[f"config1_attack{atk}"] = load_snort_log(path)
    # Config 3
    path = os.path.join(snort_dir, "config3_attack_only.txt")
    if os.path.exists(path):
        logs["config3"] = load_snort_log(path)
    return logs


@st.cache_data
def load_all_ping_data(data_dir: str) -> dict:
    """Load all ping results."""
    ping_dir = os.path.join(data_dir, "network_ping")
    results = {}
    if not os.path.isdir(ping_dir):
        return results
    for f in glob.glob(os.path.join(ping_dir, "ping_*.txt")):
        name = os.path.basename(f).replace(".txt", "")
        results[name] = parse_ping_results(f)
    return results


@st.cache_data
def load_all_iperf_data(data_dir: str) -> dict:
    """Load all iperf results."""
    ping_dir = os.path.join(data_dir, "network_ping")
    results = {}
    if not os.path.isdir(ping_dir):
        return results
    for f in glob.glob(os.path.join(ping_dir, "iperf_*.txt")):
        name = os.path.basename(f).replace(".txt", "")
        results[name] = parse_iperf_results(f)
    return results


# ─────────────────────────────────────────────────────────────────────────────
# PAGE: OVERVIEW
# ─────────────────────────────────────────────────────────────────────────────

def page_overview(data_dir):
    st.markdown('<div class="main-header">🛡️ Integrated Network Security Framework — Dashboard</div>', unsafe_allow_html=True)
    st.markdown("**MSc Information Technology — Research Project Phase 4**")
    st.markdown("---")

    # Load data
    fw_logs = load_all_firewall_logs(data_dir)
    snort_logs = load_all_snort_logs(data_dir)
    ping_data = load_all_ping_data(data_dir)
    iperf_data = load_all_iperf_data(data_dir)

    # Summary metrics
    col1, col2, col3, col4 = st.columns(4)

    total_fw_entries = sum(len(df) for df in fw_logs.values())
    total_snort_alerts = sum(len(df) for df in snort_logs.values())
    configs_loaded = len(fw_logs)

    with col1:
        st.metric("📋 Firewall Log Entries", f"{total_fw_entries:,}")
    with col2:
        st.metric("🚨 Snort Alerts", f"{total_snort_alerts:,}")
    with col3:
        st.metric("⚙️ Configurations Loaded", f"{configs_loaded}/5")
    with col4:
        st.metric("📡 Ping Tests Loaded", f"{len(ping_data)}")

    st.markdown("---")

    # Network Architecture Overview
    st.markdown("### 🏗️ Network Architecture")
    col_a, col_b = st.columns(2)

    with col_a:
        st.markdown("**VLAN Structure**")
        vlan_df = pd.DataFrame([
            {"VLAN": name, "Subnet": info["subnet"], "Gateway": info["gateway"]}
            for name, info in VLANS.items()
        ])
        st.dataframe(vlan_df, use_container_width=True, hide_index=True)

    with col_b:
        st.markdown("**Custom Snort Rules (SIDs)**")
        sid_df = pd.DataFrame([
            {"SID": sid, "Detection": name}
            for sid, name in SNORT_SIDS.items()
        ])
        st.dataframe(sid_df, use_container_width=True, hide_index=True)

    # Quick Detection Summary
    st.markdown("---")
    st.markdown("### 📊 Quick Detection Summary (Config 1 — Full Framework)")

    if "config1_attack1" in snort_logs:
        all_config1 = pd.concat([df for key, df in snort_logs.items() if key.startswith("config1")], ignore_index=True)
        if not all_config1.empty:
            sid_counts = all_config1.groupby("sid").size().reset_index(name="count")
            sid_counts["attack_type"] = sid_counts["sid"].map(SNORT_SIDS)
            fig = px.bar(
                sid_counts, x="attack_type", y="count",
                title="Snort Alert Count by Attack Type (Config 1)",
                labels={"attack_type": "Attack Type", "count": "Alert Count"},
                color="count", color_continuous_scale="Reds",
            )
            st.plotly_chart(fig, use_container_width=True)

    # System Status
    st.markdown("---")
    st.markdown("### ⚙️ System Status")
    status_items = []
    for i in range(1, 6):
        has_fw = i in fw_logs
        has_snort = any(k.startswith(f"config{i}") for k in snort_logs.keys())
        status_items.append({
            "Configuration": CONFIG_NAMES.get(i, f"Config {i}"),
            "Firewall Logs": "✅" if has_fw else "❌",
            "Snort Alerts": "✅" if has_snort else "❌",
            "Entries": len(fw_logs.get(i, [])) if has_fw else 0,
        })
    st.dataframe(pd.DataFrame(status_items), use_container_width=True, hide_index=True)


# ─────────────────────────────────────────────────────────────────────────────
# PAGE: LIVE MONITORING
# ─────────────────────────────────────────────────────────────────────────────

def page_live_monitoring(data_dir):
    st.markdown('<div class="main-header">📡 Live Log Monitoring</div>', unsafe_allow_html=True)

    st.markdown("""
    This page reads the latest log entries from your pfSense firewall and Snort IDS.
    **To enable live monitoring:**
    1. Configure pfSense syslog forwarding to this Ubuntu machine (see Phase 2 Guide, Part B7)
    2. Ensure rsyslog is running: `sudo systemctl status rsyslog`
    3. Logs arrive at `/var/log/pfsense.log`
    """)

    st.markdown("---")

    # Log source selection
    col1, col2 = st.columns(2)
    with col1:
        log_source = st.selectbox("Log Source", [
            "Syslog (Live) — /var/log/pfsense.log",
            "Firewall Filtered Log (File)",
            "Snort Alert Log (File)",
        ])
    with col2:
        refresh_rate = st.slider("Refresh Rate (seconds)", 1, 30, 5)

    st.markdown("---")

    if "Syslog" in log_source:
        syslog_path = st.text_input("Syslog Path", value="/var/log/pfsense.log")
        tail_lines = st.number_input("Lines to show", min_value=50, max_value=5000, value=200)

        if st.button("🔄 Refresh Now") or st.checkbox("Auto-refresh", value=False):
            if os.path.exists(syslog_path):
                with open(syslog_path, "r", errors="ignore") as f:
                    lines = f.readlines()
                recent = lines[-tail_lines:]

                # Parse and display
                fw_records = []
                snort_records = []
                for line in recent:
                    if "filterlog" in line:
                        parsed = parse_filterlog_line(line)
                        if parsed:
                            fw_records.append(parsed)
                    if any(kw in line for kw in ["SCAN", "DOS", "BRUTE", "Flood", "Hopping"]):
                        parsed = parse_snort_alert_line(line)
                        if parsed:
                            snort_records.append(parsed)

                col_a, col_b = st.columns(2)
                with col_a:
                    st.markdown(f"#### 🔥 Firewall Events ({len(fw_records)})")
                    if fw_records:
                        fw_df = pd.DataFrame(fw_records)
                        # Action summary
                        action_counts = fw_df["action"].value_counts()
                        fig = px.pie(values=action_counts.values, names=action_counts.index,
                                     title="Pass vs Block", color_discrete_map={"pass": "#2ecc71", "block": "#e74c3c"})
                        st.plotly_chart(fig, use_container_width=True)
                        st.dataframe(fw_df[["timestamp", "action", "protocol", "src_ip", "dst_ip", "vlan"]].tail(50),
                                     use_container_width=True, hide_index=True)

                with col_b:
                    st.markdown(f"#### 🚨 Snort Alerts ({len(snort_records)})")
                    if snort_records:
                        snort_df = pd.DataFrame(snort_records)
                        alert_counts = snort_df["attack_type"].value_counts()
                        fig = px.bar(x=alert_counts.index, y=alert_counts.values,
                                     title="Alerts by Attack Type", labels={"x": "Attack", "y": "Count"},
                                     color=alert_counts.values, color_continuous_scale="Oranges")
                        st.plotly_chart(fig, use_container_width=True)
                        st.dataframe(snort_df[["timestamp", "attack_type", "src_ip", "dst_ip"]].tail(50),
                                     use_container_width=True, hide_index=True)
            else:
                st.error(f"File not found: {syslog_path}")
                st.info("Make sure pfSense syslog forwarding is configured (Phase 2, Part B7)")

    elif "Firewall" in log_source:
        config_num = st.selectbox("Select Configuration", [1, 2, 3, 4, 5], format_func=lambda x: CONFIG_NAMES[x])
        fw_logs = load_all_firewall_logs(data_dir)
        if config_num in fw_logs:
            df = fw_logs[config_num]
            if not df.empty:
                # Filter options
                col1, col2, col3 = st.columns(3)
                with col1:
                    action_filter = st.multiselect("Action", ["pass", "block"], default=["pass", "block"])
                with col2:
                    proto_filter = st.multiselect("Protocol", df["protocol"].unique().tolist(), default=df["protocol"].unique().tolist())
                with col3:
                    vlan_filter = st.multiselect("VLAN", df["vlan"].unique().tolist(), default=df["vlan"].unique().tolist()[:4])

                filtered = df[
                    (df["action"].isin(action_filter)) &
                    (df["protocol"].isin(proto_filter)) &
                    (df["vlan"].isin(vlan_filter))
                ]

                st.markdown(f"**Showing {len(filtered):,} of {len(df):,} entries**")

                # Charts
                col_a, col_b = st.columns(2)
                with col_a:
                    action_counts = filtered["action"].value_counts()
                    fig = px.pie(values=action_counts.values, names=action_counts.index,
                                 title="Pass/Block Distribution", color_discrete_map={"pass": "#2ecc71", "block": "#e74c3c"})
                    st.plotly_chart(fig, use_container_width=True)
                with col_b:
                    proto_counts = filtered["protocol"].value_counts()
                    fig = px.bar(x=proto_counts.index, y=proto_counts.values,
                                 title="Protocol Distribution", labels={"x": "Protocol", "y": "Count"},
                                 color=proto_counts.values, color_continuous_scale="Blues")
                    st.plotly_chart(fig, use_container_width=True)

                # Timeline
                if "timestamp" in filtered.columns and filtered["timestamp"].notna().any():
                    timeline = filtered.set_index("timestamp").resample("1min")["action"].value_counts().unstack(fill_value=0)
                    fig = px.area(timeline, title="Traffic Timeline (per minute)", labels={"value": "Count", "timestamp": "Time"})
                    st.plotly_chart(fig, use_container_width=True)

                st.dataframe(filtered.tail(200), use_container_width=True, hide_index=True)
        else:
            st.warning(f"No firewall log loaded for Config {config_num}")

    else:  # Snort
        snort_logs = load_all_snort_logs(data_dir)
        selected = st.selectbox("Select Attack Log", list(snort_logs.keys()))
        if selected and selected in snort_logs:
            df = snort_logs[selected]
            if not df.empty:
                col_a, col_b = st.columns(2)
                with col_a:
                    st.metric("Total Alerts", len(df))
                with col_b:
                    unique_sids = df["sid"].nunique()
                    st.metric("Unique SIDs Triggered", unique_sids)

                sid_counts = df["sid"].value_counts().reset_index()
                sid_counts.columns = ["SID", "count"]
                sid_counts["attack_type"] = sid_counts["SID"].map(SNORT_SIDS)
                fig = px.bar(sid_counts, x="attack_type", y="count", title="Alerts by SID",
                             color="count", color_continuous_scale="Reds")
                st.plotly_chart(fig, use_container_width=True)
                st.dataframe(df, use_container_width=True, hide_index=True)
        else:
            st.warning("No Snort logs found")


# ─────────────────────────────────────────────────────────────────────────────
# PAGE: DETECTION ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def page_detection_analysis(data_dir):
    st.markdown('<div class="main-header">🔍 Detection Analysis</div>', unsafe_allow_html=True)

    snort_logs = load_all_snort_logs(data_dir)
    fw_logs = load_all_firewall_logs(data_dir)

    st.markdown("### 📊 Detection Rate by Attack Type")

    # Build detection matrix from actual data
    config1_attacks = {}
    for atk in range(1, 9):
        key = f"config1_attack{atk}"
        if key in snort_logs and not snort_logs[key].empty:
            df = snort_logs[key]
            primary_sid = ATTACK_SIDS[atk]
            primary_count = len(df[df["sid"] == primary_sid])
            total_count = len(df)
            config1_attacks[atk] = {
                "attack": SNORT_SIDS.get(primary_sid, f"Attack {atk}"),
                "primary_alerts": primary_count,
                "total_alerts": total_count,
                "detected": primary_count > 0 or total_count > 0,
            }
        else:
            config1_attacks[atk] = {
                "attack": SNORT_SIDS.get(ATTACK_SIDS[atk], f"Attack {atk}"),
                "primary_alerts": 0,
                "total_alerts": 0,
                "detected": False,
            }

    # Config 3
    config3_detected = {}
    if "config3" in snort_logs and not snort_logs["config3"].empty:
        df3 = snort_logs["config3"]
        for sid, name in SNORT_SIDS.items():
            count = len(df3[df3["sid"] == sid])
            config3_detected[name] = count
    else:
        for sid, name in SNORT_SIDS.items():
            config3_detected[name] = 0

    # Build comparison dataframe
    comparison_rows = []
    for atk_num, info in config1_attacks.items():
        sid = ATTACK_SIDS[atk_num]
        name = SNORT_SIDS.get(sid, f"Attack {atk_num}")
        c3_count = config3_detected.get(name, 0)
        comparison_rows.append({
            "Attack": name,
            "Config 1 (Full)": info["total_alerts"],
            "Config 3 (IDS Only)": c3_count,
            "Detected Config 1": "✅" if info["total_alerts"] > 0 else "❌",
            "Detected Config 3": "✅" if c3_count > 0 else "❌",
        })

    comp_df = pd.DataFrame(comparison_rows)
    st.dataframe(comp_df, use_container_width=True, hide_index=True)

    # Grouped bar chart
    fig = go.Figure()
    fig.add_trace(go.Bar(
        name="Config 1 (Full Framework)",
        x=comp_df["Attack"], y=comp_df["Config 1 (Full)"],
        marker_color="#2ecc71"
    ))
    fig.add_trace(go.Bar(
        name="Config 3 (IDS Only)",
        x=comp_df["Attack"], y=comp_df["Config 3 (IDS Only)"],
        marker_color="#e74c3c"
    ))
    fig.update_layout(
        title="Detection Comparison: Config 1 vs Config 3",
        xaxis_title="Attack Type", yaxis_title="Alert Count",
        barmode="group"
    )
    st.plotly_chart(fig, use_container_width=True)

    # Detection rate summary
    st.markdown("---")
    st.markdown("### 📈 Detection Rate Summary")

    c1_detected = sum(1 for info in config1_attacks.values() if info["total_alerts"] > 0)
    c3_detected = sum(1 for name in SNORT_SIDS.values() if config3_detected.get(name, 0) > 0)

    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Config 1 Detection Rate", f"{c1_detected}/8 ({c1_detected/8*100:.1f}%)")
    with col2:
        st.metric("Config 3 Detection Rate", f"{c3_detected}/8 ({c3_detected/8*100:.1f}%)")
    with col3:
        improvement = (c1_detected - c3_detected) / 8 * 100
        st.metric("Improvement", f"+{improvement:.1f}%", delta=f"+{c1_detected - c3_detected} attacks")

    # Detection gap analysis
    st.markdown("---")
    st.markdown("### 🔎 Detection Gap Analysis")
    st.markdown("Attacks detected by Config 1 but **missed** by Config 3 (IDS without firewall rules):")

    missed = []
    for atk_num, info in config1_attacks.items():
        sid = ATTACK_SIDS[atk_num]
        name = SNORT_SIDS.get(sid, f"Attack {atk_num}")
        c3_count = config3_detected.get(name, 0)
        if info["total_alerts"] > 0 and c3_count == 0:
            missed.append({
                "Attack": name,
                "SID": sid,
                "Config 1 Alerts": info["total_alerts"],
                "Reason": "Traffic not routed through monitored trunk link without FW rules"
            })

    if missed:
        st.dataframe(pd.DataFrame(missed), use_container_width=True, hide_index=True)
    else:
        st.info("No detection gaps found (or Config 3 data not available)")

    # Cross-SID triggering
    st.markdown("---")
    st.markdown("### 🔗 Cross-SID Triggering Analysis (Config 1)")
    if "config1_attack3" in snort_logs and not snort_logs["config1_attack3"].empty:
        df3 = snort_logs["config1_attack3"]
        sid_counts = df3["sid"].value_counts().reset_index()
        sid_counts.columns = ["SID", "count"]
        sid_counts["attack_type"] = sid_counts["SID"].map(SNORT_SIDS)
        st.markdown("**Attack 3 (SYN Flood) triggers multiple rules:**")
        st.dataframe(sid_counts, use_container_width=True, hide_index=True)
        fig = px.pie(sid_counts, values="count", names="attack_type", title="Cross-SID: SYN Flood Alert Distribution")
        st.plotly_chart(fig, use_container_width=True)


# ─────────────────────────────────────────────────────────────────────────────
# PAGE: FIREWALL ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def page_firewall_analysis(data_dir):
    st.markdown('<div class="main-header">🔥 Firewall Traffic Analysis</div>', unsafe_allow_html=True)

    fw_logs = load_all_firewall_logs(data_dir)

    if not fw_logs:
        st.error("No firewall logs found. Check your data directory.")
        return

    # Pass/Block summary across all configs
    st.markdown("### 📊 Pass/Block Decision Summary Across Configurations")

    summary_rows = []
    for config_num, df in sorted(fw_logs.items()):
        if df.empty:
            continue
        total = len(df)
        passes = len(df[df["action"] == "pass"])
        blocks = len(df[df["action"] == "block"])
        summary_rows.append({
            "Configuration": CONFIG_NAMES.get(config_num, f"Config {config_num}"),
            "Total Entries": total,
            "Pass": passes,
            "Block": blocks,
            "Pass %": f"{passes/total*100:.1f}%",
            "Block %": f"{blocks/total*100:.1f}%",
        })

    if summary_rows:
        st.dataframe(pd.DataFrame(summary_rows), use_container_width=True, hide_index=True)

        # Stacked bar chart
        fig = go.Figure()
        configs = [r["Configuration"] for r in summary_rows]
        fig.add_trace(go.Bar(name="Pass", x=configs, y=[r["Total Entries"] * float(r["Pass %"].strip('%')) / 100 for r in summary_rows], marker_color="#2ecc71"))
        fig.add_trace(go.Bar(name="Block", x=configs, y=[r["Total Entries"] * float(r["Block %"].strip('%')) / 100 for r in summary_rows], marker_color="#e74c3c"))
        fig.update_layout(title="Pass/Block Distribution by Configuration", barmode="stack", xaxis_title="Configuration", yaxis_title="Packet Count")
        st.plotly_chart(fig, use_container_width=True)

    st.markdown("---")

    # Detailed per-config analysis
    st.markdown("### 🔍 Detailed Configuration Analysis")
    selected_config = st.selectbox("Select Configuration", sorted(fw_logs.keys()), format_func=lambda x: CONFIG_NAMES.get(x, f"Config {x}"))

    if selected_config in fw_logs:
        df = fw_logs[selected_config]
        if not df.empty:
            col1, col2, col3, col4 = st.columns(4)
            with col1:
                st.metric("Total Packets", f"{len(df):,}")
            with col2:
                st.metric("Passed", f"{len(df[df['action']=='pass']):,}")
            with col3:
                st.metric("Blocked", f"{len(df[df['action']=='block']):,}")
            with col4:
                attacker_pkts = len(df[df["is_attacker_src"]])
                st.metric("From Attacker", f"{attacker_pkts:,}")

            # VLAN breakdown
            st.markdown("#### Traffic by VLAN Interface")
            vlan_counts = df["vlan"].value_counts().reset_index()
            vlan_counts.columns = ["VLAN", "count"]
            fig = px.bar(vlan_counts, x="VLAN", y="count", title="Packet Count by VLAN",
                         color="count", color_continuous_scale="Viridis")
            st.plotly_chart(fig, use_container_width=True)

            # Protocol distribution
            col_a, col_b = st.columns(2)
            with col_a:
                proto_counts = df["protocol"].value_counts()
                fig = px.pie(values=proto_counts.values, names=proto_counts.index, title="Protocol Distribution")
                st.plotly_chart(fig, use_container_width=True)
            with col_b:
                action_by_vlan = df.groupby(["vlan", "action"]).size().unstack(fill_value=0)
                fig = px.bar(action_by_vlan, title="Pass/Block by VLAN", barmode="stack",
                             color_discrete_map={"pass": "#2ecc71", "block": "#e74c3c"})
                st.plotly_chart(fig, use_container_width=True)

            # Attacker traffic breakdown
            if selected_config == 1:
                st.markdown("---")
                st.markdown("#### 🎯 Attacker Traffic (192.168.200.50) Breakdown")
                attacker_df = df[df["is_attacker_src"]]
                if not attacker_df.empty:
                    col_x, col_y = st.columns(2)
                    with col_x:
                        atk_action = attacker_df["action"].value_counts()
                        fig = px.pie(values=atk_action.values, names=atk_action.index,
                                     title="Attacker: Pass vs Block",
                                     color_discrete_map={"pass": "#2ecc71", "block": "#e74c3c"})
                        st.plotly_chart(fig, use_container_width=True)
                    with col_y:
                        atk_vlan = attacker_df["vlan"].value_counts()
                        fig = px.bar(x=atk_vlan.index, y=atk_vlan.values,
                                     title="Attacker Traffic by Destination VLAN",
                                     labels={"x": "VLAN", "y": "Packets"},
                                     color=atk_vlan.values, color_continuous_scale="Reds")
                        st.plotly_chart(fig, use_container_width=True)


# ─────────────────────────────────────────────────────────────────────────────
# PAGE: PERFORMANCE
# ─────────────────────────────────────────────────────────────────────────────

def page_performance(data_dir):
    st.markdown('<div class="main-header">⚡ Performance Evaluation</div>', unsafe_allow_html=True)

    ping_data = load_all_ping_data(data_dir)
    iperf_data = load_all_iperf_data(data_dir)

    # ── Latency ──
    st.markdown("### 📊 Round-Trip Latency (Ping)")

    if ping_data:
        latency_rows = []
        for name, stats in sorted(ping_data.items()):
            parts = name.replace("ping_", "").split("_")
            if len(parts) >= 2:
                config = parts[0].replace("config", "Config ")
                target = "_".join(parts[1:])
            else:
                config = name
                target = ""
            latency_rows.append({
                "Test": name,
                "Configuration": config,
                "Target": target,
                "Min (ms)": stats["min"],
                "Avg (ms)": stats["avg"],
                "Max (ms)": stats["max"],
                "Loss %": stats["loss_pct"],
            })

        lat_df = pd.DataFrame(latency_rows)
        st.dataframe(lat_df, use_container_width=True, hide_index=True)

        # Grouped bar chart
        fig = go.Figure()
        targets = lat_df["Target"].unique()
        configs = lat_df["Configuration"].unique()
        colors = {"Config 1": "#2ecc71", "Config 2": "#3498db", "Config 5": "#e74c3c"}

        for config in configs:
            config_data = lat_df[lat_df["Configuration"] == config]
            fig.add_trace(go.Bar(
                name=config,
                x=config_data["Target"],
                y=config_data["Avg (ms)"],
                marker_color=colors.get(config, "#95a5a6"),
                error_y=dict(
                    type="data",
                    array=config_data["Max (ms)"] - config_data["Avg (ms)"],
                    visible=True
                )
            ))

        fig.update_layout(
            title="Average Latency by Configuration and Target",
            xaxis_title="Target VLAN", yaxis_title="Latency (ms)",
            barmode="group"
        )
        st.plotly_chart(fig, use_container_width=True)

        # Packet loss
        st.markdown("---")
        st.markdown("### 📉 Packet Loss")
        fig_loss = go.Figure()
        for config in configs:
            config_data = lat_df[lat_df["Configuration"] == config]
            fig_loss.add_trace(go.Bar(
                name=config,
                x=config_data["Target"],
                y=config_data["Loss %"],
                marker_color=colors.get(config, "#95a5a6"),
            ))
        fig_loss.update_layout(title="Packet Loss by Configuration", xaxis_title="Target", yaxis_title="Loss %", barmode="group")
        st.plotly_chart(fig_loss, use_container_width=True)
    else:
        st.warning("No ping data found in network_ping/ folder")

    # ── Throughput ──
    st.markdown("---")
    st.markdown("### 📊 Throughput (iperf3)")

    if iperf_data:
        tput_rows = []
        for name, stats in sorted(iperf_data.items()):
            config = name.replace("iperf_", "").replace("config", "Config ")
            tput_rows.append({
                "Configuration": config,
                "Sender Throughput": stats["sender_display"],
                "Receiver Throughput": stats["receiver_display"],
                "Sender (bps)": stats["sender_bps"],
            })

        tput_df = pd.DataFrame(tput_rows)
        st.dataframe(tput_df[["Configuration", "Sender Throughput", "Receiver Throughput"]], use_container_width=True, hide_index=True)

        fig = px.bar(
            tput_df, x="Configuration", y="Sender (bps)",
            title="Throughput Comparison (Sender)",
            color="Sender (bps)", color_continuous_scale="Greens",
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.warning("No iperf data found in network_ping/ folder")

    # ── Key Finding ──
    st.markdown("---")
    st.markdown("### 💡 Key Finding")
    st.success("""
    **The integrated framework (Config 1) achieves the lowest latency and highest throughput.**
    - Config 1 mean latency: ~95 ms across targets
    - Config 5 mean latency: ~808 ms across targets
    - Config 1 throughput: 35.0 Kbits/sec (19× the baseline)
    - Snort operates on SPAN copy (zero inline latency overhead)
    """)


# ─────────────────────────────────────────────────────────────────────────────
# PAGE: CONFIGURATION COMPARISON
# ─────────────────────────────────────────────────────────────────────────────

def page_config_comparison(data_dir):
    st.markdown('<div class="main-header">⚖️ Configuration Comparison</div>', unsafe_allow_html=True)

    st.markdown("""
    Five configurations were tested to evaluate the integrated framework against individual components:

    | Config | Firewall | VLAN Seg | Snort IDS | Purpose |
    |--------|----------|----------|-----------|---------|
    | 1      | ✅       | ✅       | ✅        | Full integrated framework |
    | 2      | ✅       | ✅       | ❌        | Firewall only |
    | 3      | ❌       | ✅       | ✅        | IDS only |
    | 4      | ❌       | ✅       | ❌        | VLAN only |
    | 5      | ❌       | ❌       | ❌        | Baseline |
    """)

    fw_logs = load_all_firewall_logs(data_dir)
    snort_logs = load_all_snort_logs(data_dir)

    # Firewall comparison
    st.markdown("### 🔥 Firewall Enforcement Comparison")
    fw_comparison = []
    for config_num in range(1, 6):
        if config_num in fw_logs and not fw_logs[config_num].empty:
            df = fw_logs[config_num]
            total = len(df)
            passes = len(df[df["action"] == "pass"])
            blocks = len(df[df["action"] == "block"])
            fw_comparison.append({
                "Config": config_num,
                "Description": CONFIG_NAMES[config_num],
                "Total": total,
                "Pass": passes,
                "Block": blocks,
                "Block Rate": f"{blocks/total*100:.1f}%",
            })
        else:
            fw_comparison.append({
                "Config": config_num,
                "Description": CONFIG_NAMES[config_num],
                "Total": 0, "Pass": 0, "Block": 0, "Block Rate": "N/A"
            })

    fw_comp_df = pd.DataFrame(fw_comparison)
    st.dataframe(fw_comp_df, use_container_width=True, hide_index=True)

    # Visual comparison
    fig = go.Figure()
    valid_configs = [r for r in fw_comparison if r["Total"] > 0]
    if valid_configs:
        fig.add_trace(go.Bar(
            name="Pass",
            x=[f"Config {r['Config']}" for r in valid_configs],
            y=[r["Pass"] for r in valid_configs],
            marker_color="#2ecc71"
        ))
        fig.add_trace(go.Bar(
            name="Block",
            x=[f"Config {r['Config']}" for r in valid_configs],
            y=[r["Block"] for r in valid_configs],
            marker_color="#e74c3c"
        ))
        fig.update_layout(title="Pass/Block by Configuration", barmode="stack")
        st.plotly_chart(fig, use_container_width=True)

    # Research Questions Answered
    st.markdown("---")
    st.markdown("### 📝 Research Questions Answered")

    st.markdown("""
    **RQ1: How to integrate VLAN segmentation, firewall rules, and IDS monitoring?**
    > Achieved on a single pfSense platform through VLAN sub-interfaces, explicit inter-VLAN access
    > control rules (Zero Trust), and Snort IDS monitoring via SPAN session. Requires 9 firewall
    > rules and 8 custom Snort rules across 5 department VLANs.

    **RQ2: How much does the integrated framework outperform individual components?**
    > **37.5 percentage point improvement**: 100% detection (8/8 attacks) for integrated framework
    > vs 62.5% (5/8) for IDS alone. The 3 additional attacks detected — FIN Scan, SSH Brute Force,
    > and VLAN Hopping — span three distinct threat categories.

    **RQ3: Is the performance overhead acceptable?**
    > The integrated framework is **faster**, not slower. Mean latency 95.32 ms vs 807.56 ms baseline.
    > Throughput 35.0 vs 1.85 Kbits/sec. Snort on SPAN adds zero inline latency.
    """)


# ─────────────────────────────────────────────────────────────────────────────
# PAGE: SNORT ALERT DEEP DIVE
# ─────────────────────────────────────────────────────────────────────────────

def page_snort_deep_dive(data_dir):
    st.markdown('<div class="main-header">🚨 Snort Alert Deep Dive</div>', unsafe_allow_html=True)

    snort_logs = load_all_snort_logs(data_dir)

    if not snort_logs:
        st.warning("No Snort logs found.")
        return

    # SID reference table
    st.markdown("### 📖 Custom Snort Rules Reference")
    rules_ref = pd.DataFrame([
        {"SID": 1000001, "Rule": 'alert tcp any any -> any any (msg:"SCAN SYN Scan Detected"; flags:S; threshold:type both, track by_src, count 20, seconds 10; ...)', "Attack": "SYN Port Scan"},
        {"SID": 1000002, "Rule": 'alert tcp any any -> any any (msg:"SCAN FIN Scan Detected"; flags:F; threshold:type both, track by_src, count 15, seconds 10; ...)', "Attack": "FIN Stealth Scan"},
        {"SID": 1000003, "Rule": 'alert tcp any any -> any any (msg:"DOS SYN Flood"; flags:S; threshold:type both, track by_src, count 100, seconds 5; ...)', "Attack": "SYN Flood DoS"},
        {"SID": 1000004, "Rule": 'alert icmp any any -> any any (msg:"DOS ICMP Flood"; threshold:type both, track by_src, count 50, seconds 5; ...)', "Attack": "ICMP Flood DoS"},
        {"SID": 1000005, "Rule": 'alert tcp any any -> any 22 (msg:"BRUTE FORCE SSH"; flags:S; threshold:type both, track by_dst, count 10, seconds 60; ...)', "Attack": "SSH Brute Force"},
        {"SID": 1000006, "Rule": 'alert tcp any any -> any 21 (msg:"BRUTE FORCE FTP"; flags:S; threshold:type both, track by_dst, count 10, seconds 60; ...)', "Attack": "FTP Brute Force"},
        {"SID": 1000007, "Rule": 'alert any any -> any any (msg:"VLAN Hopping Double Tag"; content:"|81 00|"; depth:4; content:"|81 00|"; distance:0; ...)', "Attack": "VLAN Hopping"},
        {"SID": 1000008, "Rule": 'alert tcp any any -> any 23 (msg:"BRUTE FORCE Telnet"; flags:S; threshold:type both, track by_dst, count 10, seconds 60; ...)', "Attack": "Telnet Brute Force"},
    ])
    st.dataframe(rules_ref, use_container_width=True, hide_index=True)

    st.markdown("---")

    # Per-attack analysis
    st.markdown("### 📊 Alert Analysis by Attack")

    attack_tabs = st.tabs([f"Attack {i}" for i in range(1, 9)])

    for i, tab in enumerate(attack_tabs, 1):
        with tab:
            key = f"config1_attack{i}"
            if key in snort_logs and not snort_logs[key].empty:
                df = snort_logs[key]
                expected_sid = ATTACK_SIDS[i]
                # Use the predominant SID present in the file so mislabeled files still display correctly
                try:
                    observed_sid = int(df["sid"].mode()[0]) if not df["sid"].empty else expected_sid
                except Exception:
                    observed_sid = expected_sid
                sid = observed_sid
                attack_name = SNORT_SIDS.get(sid, f"Attack {i}")

                col1, col2, col3 = st.columns(3)
                with col1:
                    st.metric("Total Alerts", len(df))
                with col2:
                    primary = len(df[df["sid"] == sid])
                    st.metric(f"Primary SID ({sid})", primary)
                with col3:
                    cross = len(df[df["sid"] != sid])
                    st.metric("Cross-SID Triggers", cross)

                # SID breakdown
                sid_breakdown = df["sid"].value_counts().reset_index()
                sid_breakdown.columns = ["SID", "count"]
                sid_breakdown["attack_type"] = sid_breakdown["SID"].map(SNORT_SIDS)
                fig = px.bar(sid_breakdown, x="attack_type", y="count",
                             title=f"{attack_name} — SID Breakdown",
                             color="count", color_continuous_scale="Reds")
                st.plotly_chart(fig, use_container_width=True, key=f"atk{i}_sid_breakdown")

                # Source/Destination IPs
                col_a, col_b = st.columns(2)
                with col_a:
                    src_counts = df["src_ip"].value_counts().head(10)
                    fig = px.bar(x=src_counts.index, y=src_counts.values,
                                 title="Source IPs", labels={"x": "IP", "y": "Count"})
                    st.plotly_chart(fig, use_container_width=True, key=f"atk{i}_src")
                with col_b:
                    dst_counts = df["dst_ip"].value_counts().head(10)
                    fig = px.bar(x=dst_counts.index, y=dst_counts.values,
                                 title="Destination IPs", labels={"x": "IP", "y": "Count"})
                    st.plotly_chart(fig, use_container_width=True, key=f"atk{i}_dst")

                st.dataframe(df, use_container_width=True, hide_index=True)
            else:
                st.info(f"No data for Attack {i}")

    # Config 3 comparison
    st.markdown("---")
    st.markdown("### ⚖️ Config 3 (IDS Only) Alerts")
    if "config3" in snort_logs and not snort_logs["config3"].empty:
        df3 = snort_logs["config3"]
        st.metric("Total Config 3 Alerts", len(df3))

        sid3 = df3["sid"].value_counts().reset_index()
        sid3.columns = ["SID", "count"]
        sid3["attack_type"] = sid3["SID"].map(SNORT_SIDS)
        fig = px.bar(sid3, x="attack_type", y="count",
                     title="Config 3 — Alerts by SID",
                     color="count", color_continuous_scale="Oranges")
        st.plotly_chart(fig, use_container_width=True)
        st.dataframe(df3, use_container_width=True, hide_index=True)
    else:
        st.info("No Config 3 Snort data available")


# ─────────────────────────────────────────────────────────────────────────────
# PAGE: REPORT GENERATOR
# ─────────────────────────────────────────────────────────────────────────────

def page_report_generator(data_dir):
    st.markdown('<div class="main-header">📄 Report Data Export</div>', unsafe_allow_html=True)

    st.markdown("Export processed data for your dissertation tables and charts.")

    fw_logs = load_all_firewall_logs(data_dir)
    snort_logs = load_all_snort_logs(data_dir)
    ping_data = load_all_ping_data(data_dir)
    iperf_data = load_all_iperf_data(data_dir)

    # Export options
    st.markdown("### 📥 Export Options")

    if st.button("📊 Generate All Summary Tables"):
        st.markdown("#### Table: Firewall Traffic Decisions by Configuration")
        rows = []
        for cfg, df in sorted(fw_logs.items()):
            if not df.empty:
                rows.append({
                    "Config": cfg,
                    "Total": len(df),
                    "Pass": len(df[df["action"]=="pass"]),
                    "Block": len(df[df["action"]=="block"]),
                })
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

        st.markdown("#### Table: Detection Matrix")
        det_rows = []
        for atk in range(1, 9):
            key = f"config1_attack{atk}"
            sid = ATTACK_SIDS[atk]
            name = SNORT_SIDS.get(sid, f"Attack {atk}")
            c1 = len(snort_logs[key]) if key in snort_logs and not snort_logs[key].empty else 0
            c3 = len(snort_logs["config3"][snort_logs["config3"]["sid"]==sid]) if "config3" in snort_logs and not snort_logs["config3"].empty else 0
            det_rows.append({"Attack": name, "SID": sid, "Config 1 Alerts": c1, "Config 3 Alerts": c3})
        st.dataframe(pd.DataFrame(det_rows), use_container_width=True, hide_index=True)

        st.markdown("#### Table: Latency Results")
        lat_rows = []
        for name, stats in sorted(ping_data.items()):
            lat_rows.append({"Test": name, "Min": stats["min"], "Avg": stats["avg"], "Max": stats["max"], "Loss%": stats["loss_pct"]})
        st.dataframe(pd.DataFrame(lat_rows), use_container_width=True, hide_index=True)

        st.markdown("#### Table: Throughput Results")
        tput_rows = []
        for name, stats in sorted(iperf_data.items()):
            tput_rows.append({"Test": name, "Sender": stats["sender_display"], "Receiver": stats["receiver_display"]})
        st.dataframe(pd.DataFrame(tput_rows), use_container_width=True, hide_index=True)


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    st.sidebar.markdown("# 🛡️ Dashboard Navigation")
    page = st.sidebar.radio("Go to", [
        "🏠 Overview",
        "📡 Live Monitoring",
        "🔍 Detection Analysis",
        "🔥 Firewall Analysis",
        "⚡ Performance",
        "⚖️ Configuration Comparison",
        "🚨 Snort Deep Dive",
        "📄 Report Export",
    ])

    st.sidebar.markdown("---")
    data_dir = sidebar_data_loader()

    if page == "🏠 Overview":
        page_overview(data_dir)
    elif page == "📡 Live Monitoring":
        page_live_monitoring(data_dir)
    elif page == "🔍 Detection Analysis":
        page_detection_analysis(data_dir)
    elif page == "🔥 Firewall Analysis":
        page_firewall_analysis(data_dir)
    elif page == "⚡ Performance":
        page_performance(data_dir)
    elif page == "⚖️ Configuration Comparison":
        page_config_comparison(data_dir)
    elif page == "🚨 Snort Deep Dive":
        page_snort_deep_dive(data_dir)
    elif page == "📄 Report Export":
        page_report_generator(data_dir)

    # Footer
    st.sidebar.markdown("---")
    st.sidebar.markdown("**Phase 4 Dashboard**  \n*MSc IT Research Project*")


if __name__ == "__main__":
    main()
