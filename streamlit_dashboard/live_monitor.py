#!/usr/bin/env python3
"""
Live Syslog Monitor — Tails /var/log/pfsense.log and provides real-time statistics.

Run this alongside the Streamlit dashboard or standalone for terminal-based monitoring.

Usage:
    python3 live_monitor.py [--log-path /var/log/pfsense.log] [--refresh 2]
"""

import argparse
import os
import re
import time
import sys
from collections import Counter, defaultdict
from datetime import datetime


# ── Constants ──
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

ATTACKER_IP = "192.168.200.50"

INTERFACE_TO_VLAN = {
    "vtnet1.10":  "Mgmt",    "vtnet1.20":  "Finance",
    "vtnet1.30":  "HR",       "vtnet1.40":  "Eng",
    "vtnet1.50":  "DMZ",      "vtnet1.100": "LabMgmt",
    "vtnet1.200": "Atk",      "vtnet1.99":  "Native",
    "vtnet1":     "LAN",      "vtnet0":     "WAN",
}

# ── ANSI Colors ──
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
RESET = "\033[0m"
BOLD = "\033[1m"


def clear_screen():
    os.system("clear" if os.name != "nt" else "cls")


def parse_filterlog(line):
    """Parse pfSense filterlog line."""
    if "filterlog" not in line:
        return None
    try:
        parts = line.split(" filterlog[", 1)
        if len(parts) < 2:
            return None
        ts = parts[0].strip().split()[-1] if "T" in parts[0] else parts[0].strip()
        msg = parts[1].split("]: ", 1)
        if len(msg) < 2:
            return None
        fields = msg[1].split(",")
        if len(fields) < 14:
            return None
        proto_map = {"6": "TCP", "17": "UDP", "1": "ICMP"}
        return {
            "timestamp": ts,
            "interface": fields[4],
            "vlan": INTERFACE_TO_VLAN.get(fields[4], fields[4]),
            "action": fields[6],
            "protocol": proto_map.get(fields[13], fields[13]),
            "src_ip": fields[15] if len(fields) > 15 else "",
            "dst_ip": fields[17] if len(fields) > 17 else "",
        }
    except Exception:
        return None


def parse_snort_alert(line):
    """Parse Snort alert line."""
    keywords = ["SCAN", "DOS", "BRUTE", "Flood", "Hopping", "Detected"]
    if not any(kw in line for kw in keywords):
        return None
    try:
        parts = line.split(" ,", 1)
        if len(parts) < 2:
            return None
        fields = parts[1].split(",")
        if len(fields) < 6:
            return None
        sid = int(fields[1].strip())
        return {
            "timestamp": parts[0].strip(),
            "sid": sid,
            "attack": SNORT_SIDS.get(sid, f"SID {sid}"),
            "src_ip": fields[5].strip() if len(fields) > 5 else "",
            "dst_ip": fields[7].strip() if len(fields) > 7 else "",
        }
    except Exception:
        return None


def tail_log(filepath, last_n=0):
    """Read new lines from a file (tail-like)."""
    try:
        with open(filepath, "r", errors="ignore") as f:
            if last_n > 0:
                f.seek(0, 2)  # End of file
                size = f.tell()
                # Read last N bytes (approximate)
                f.seek(max(0, size - last_n * 200))
                return f.readlines()
            else:
                return f.readlines()
    except FileNotFoundError:
        return []


def display_dashboard(filepath, refresh_sec=2):
    """Main terminal dashboard loop."""
    last_size = 0
    fw_pass = 0
    fw_block = 0
    snort_alerts = Counter()
    recent_events = []

    print(f"{BOLD}{CYAN}🛡️  Network Security Live Monitor{RESET}")
    print(f"{BLUE}Monitoring: {filepath}{RESET}")
    print(f"{BLUE}Refresh: {refresh_sec}s | Ctrl+C to exit{RESET}")
    print()

    while True:
        try:
            # Check file size
            try:
                current_size = os.path.getsize(filepath)
            except OSError:
                time.sleep(refresh_sec)
                continue

            if current_size > last_size:
                # Read new content
                with open(filepath, "r", errors="ignore") as f:
                    f.seek(last_size)
                    new_lines = f.readlines()
                last_size = current_size

                for line in new_lines:
                    # Firewall log
                    fw = parse_filterlog(line)
                    if fw:
                        if fw["action"] == "pass":
                            fw_pass += 1
                        else:
                            fw_block += 1
                        recent_events.append({
                            "type": "fw",
                            "time": fw["timestamp"],
                            "action": fw["action"],
                            "proto": fw["protocol"],
                            "src": fw["src_ip"],
                            "dst": fw["dst_ip"],
                            "vlan": fw["vlan"],
                        })

                    # Snort alert
                    snort = parse_snort_alert(line)
                    if snort:
                        snort_alerts[snort["attack"]] += 1
                        recent_events.append({
                            "type": "snort",
                            "time": snort["timestamp"],
                            "attack": snort["attack"],
                            "src": snort["src_ip"],
                            "dst": snort["dst_ip"],
                        })

                # Keep only last 100 events
                recent_events = recent_events[-100:]

            # Display
            clear_screen()
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"{BOLD}{CYAN}🛡️  Network Security Live Monitor{RESET}  {now}")
            print(f"{BLUE}Source: {filepath}{RESET}")
            print()

            # Firewall summary
            total = fw_pass + fw_block
            pass_pct = (fw_pass / total * 100) if total > 0 else 0
            block_pct = (fw_block / total * 100) if total > 0 else 0
            print(f"{BOLD}═══ Firewall Traffic ═══{RESET}")
            print(f"  {GREEN}Pass: {fw_pass:,} ({pass_pct:.1f}%){RESET}  |  {RED}Block: {fw_block:,} ({block_pct:.1f}%){RESET}  |  Total: {total:,}")
            print()

            # Snort alerts
            print(f"{BOLD}═══ Snort Alerts ({sum(snort_alerts.values())} total) ═══{RESET}")
            if snort_alerts:
                for attack, count in snort_alerts.most_common():
                    color = RED if "DOS" in attack or "Flood" in attack else YELLOW
                    print(f"  {color}{attack}: {count}{RESET}")
            else:
                print(f"  {GREEN}No alerts detected{RESET}")
            print()

            # Recent events
            print(f"{BOLD}═══ Recent Events (last 10) ═══{RESET}")
            for evt in recent_events[-10:]:
                if evt["type"] == "fw":
                    action_color = GREEN if evt["action"] == "pass" else RED
                    print(f"  {action_color}[FW {evt['action'].upper()}]{RESET} {evt['proto']} {evt['src']} → {evt['dst']} ({evt['vlan']})")
                else:
                    print(f"  {RED}[SNORT] {evt['attack']}{RESET} from {evt['src']} → {evt['dst']}")

            time.sleep(refresh_sec)

        except KeyboardInterrupt:
            print(f"\n{YELLOW}Monitor stopped.{RESET}")
            break


def main():
    parser = argparse.ArgumentParser(description="Live Network Security Monitor")
    parser.add_argument("--log-path", default="/var/log/pfsense.log", help="Path to pfSense syslog")
    parser.add_argument("--refresh", type=int, default=2, help="Refresh interval in seconds")
    parser.add_argument("--tail", type=int, default=0, help="Start from last N lines (0 = read all)")
    args = parser.parse_args()

    if not os.path.exists(args.log_path):
        print(f"{RED}Error: Log file not found: {args.log_path}{RESET}")
        print(f"Make sure pfSense syslog forwarding is configured.")
        print(f"Check: sudo systemctl status rsyslog")
        sys.exit(1)

    display_dashboard(args.log_path, args.refresh)


if __name__ == "__main__":
    main()
