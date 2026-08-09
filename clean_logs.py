#!/usr/bin/env python3
"""
Log Cleaning Script for Network Security Research
Extracts firewall filterlog entries from pfSense config logs.
Extracts attack-only Snort alerts (SID 1000001-1000008) from Snort alert files.
Removes system noise, http_inspect preprocessor alerts, and non-attack entries.
"""

import os
import re
from collections import Counter

BASE = "/home/work/.openclaw/workspace/project_files"
OUT_PF = os.path.join(BASE, "cleaned_data", "pfsense_config_logs")
OUT_SN = os.path.join(BASE, "cleaned_data", "snort_alert_logs")

# ─────────────────────────────────────────────────────────────
# PART 1: Clean pfSense config logs (extract filterlog only)
# ─────────────────────────────────────────────────────────────

print("=" * 60)
print("PART 1: Cleaning pfSense config logs")
print("=" * 60)

for i in range(1, 6):
    src = os.path.join(BASE, f"pfsense_config{i}.log")
    dst = os.path.join(OUT_PF, f"config{i}_firewall_filtered.log")

    total_lines = 0
    filterlog_lines = 0
    pass_count = 0
    block_count = 0
    protocols = Counter()
    interfaces = Counter()
    src_ips = Counter()
    dst_ips = Counter()

    with open(src, "rb") as fin, open(dst, "w") as fout:
        for raw_line in fin:
            total_lines += 1
            try:
                line = raw_line.decode("utf-8", errors="replace")
            except:
                continue

            if "filterlog" not in line:
                continue

            filterlog_lines += 1
            fout.write(line)

            # Parse pass/block
            if ",pass," in line:
                pass_count += 1
            elif ",block," in line:
                block_count += 1

            # Parse protocol
            proto_match = re.search(r',(tcp|udp|icmp|igmp),', line)
            if proto_match:
                protocols[proto_match.group(1)] += 1

            # Parse interface
            iface_match = re.search(r',(vtnet1(?:\.\d+)?),', line)
            if iface_match:
                interfaces[iface_match.group(1)] += 1

            # Parse IPs (source and destination)
            ip_pattern = re.search(r'(\d+\.\d+\.\d+\.\d+),(\d+\.\d+\.\d+\.\d+),(\d+),(\d+)', line)
            if ip_pattern:
                src_ips[ip_pattern.group(1)] += 1
                dst_ips[ip_pattern.group(2)] += 1

    print(f"\n--- Config {i} ---")
    print(f"  Total lines in source:     {total_lines:,}")
    print(f"  Filterlog entries extracted: {filterlog_lines:,}")
    print(f"  Pass:  {pass_count:,}")
    print(f"  Block: {block_count:,}")
    print(f"  Protocols: {dict(protocols)}")
    print(f"  Top interfaces: {interfaces.most_common(5)}")
    print(f"  Saved to: {dst}")

# ─────────────────────────────────────────────────────────────
# PART 2: Clean Snort alert logs (attack SIDs only)
# ─────────────────────────────────────────────────────────────

print("\n" + "=" * 60)
print("PART 2: Cleaning Snort alert logs")
print("=" * 60)

ATTACK_SIDS = {1000001, 1000002, 1000003, 1000004, 1000005, 1000006, 1000007, 1000008}
SID_NAMES = {
    1000001: "SYN_Port_Scan",
    1000002: "FIN_Stealth_Scan",
    1000003: "SYN_Flood_DoS",
    1000004: "ICMP_Flood_DoS",
    1000005: "SSH_Brute_Force",
    1000006: "FTP_Brute_Force",
    1000007: "VLAN_Hopping",
    1000008: "Telnet_Brute_Force",
}

# Process Config 1 individual attack files
config1_files = []
for i in range(1, 9):
    fname = f".config1_snort_alert_attack_{i}"
    fpath = os.path.join(BASE, fname)
    if os.path.exists(fpath):
        config1_files.append((i, fname, fpath))

# Process each Config 1 attack file
config1_summary = {}

for attack_num, fname, fpath in config1_files:
    total_lines = 0
    attack_alerts = 0
    http_inspect_removed = 0
    sid_counts = Counter()
    src_ips = Counter()
    dst_ips = Counter()

    # Per-attack output file
    dst_all = os.path.join(OUT_SN, f"config1_attack{attack_num}_all_clean.txt")
    dst_attack = os.path.join(OUT_SN, f"config1_attack{attack_num}_attack_only.txt")

    with open(fpath, "r", errors="replace") as fin, \
         open(dst_all, "w") as f_all, \
         open(dst_attack, "w") as f_attack:
        for line in fin:
            total_lines += 1
            line = line.strip()
            if not line:
                continue

            # Write all non-http_inspect to clean file
            if "http_inspect" in line or "CHUNK SIZE" in line:
                http_inspect_removed += 1
                continue

            f_all.write(line + "\n")

            # Parse SID
            sid_match = re.search(r',(\d{7}),', line)
            if sid_match:
                sid = int(sid_match.group(1))
                if sid in ATTACK_SIDS:
                    attack_alerts += 1
                    sid_counts[sid] += 1
                    f_attack.write(line + "\n")

                    # Parse IPs
                    parts = line.split(",")
                    if len(parts) > 7:
                        src_ip = parts[6] if parts[6] else "N/A"
                        dst_ip = parts[8] if len(parts) > 8 else "N/A"
                        if src_ip != "N/A":
                            src_ips[src_ip] += 1
                        if dst_ip != "N/A":
                            dst_ips[dst_ip] += 1

    config1_summary[attack_num] = {
        "total": total_lines,
        "http_removed": http_inspect_removed,
        "attack_alerts": attack_alerts,
        "sid_counts": dict(sid_counts),
        "src_ips": dict(src_ips.most_common(5)),
        "dst_ips": dict(dst_ips.most_common(5)),
    }

    print(f"\nConfig 1 - Attack {attack_num}:")
    print(f"  Total lines:       {total_lines}")
    print(f"  http_inspect removed: {http_inspect_removed}")
    print(f"  Attack alerts kept:   {attack_alerts}")
    print(f"  SIDs detected:        {dict(sid_counts)}")

# Process Config 3 combined file
config3_fpath = os.path.join(BASE, ".config3_snort_alert_8_attacks_combined_alert_logs")
config3_total = 0
config3_http = 0
config3_attack = 0
config3_sids = Counter()
config3_src = Counter()
config3_dst = Counter()

dst3_all = os.path.join(OUT_SN, "config3_all_clean.txt")
dst3_attack = os.path.join(OUT_SN, "config3_attack_only.txt")

with open(config3_fpath, "r", errors="replace") as fin, \
     open(dst3_all, "w") as f_all, \
     open(dst3_attack, "w") as f_attack:
    for line in fin:
        config3_total += 1
        line = line.strip()
        if not line:
            continue

        if "http_inspect" in line or "CHUNK SIZE" in line:
            config3_http += 1
            continue

        f_all.write(line + "\n")

        sid_match = re.search(r',(\d{7}),', line)
        if sid_match:
            sid = int(sid_match.group(1))
            if sid in ATTACK_SIDS:
                config3_attack += 1
                config3_sids[sid] += 1
                f_attack.write(line + "\n")

                parts = line.split(",")
                if len(parts) > 7:
                    src_ip = parts[6] if parts[6] else "N/A"
                    dst_ip = parts[8] if len(parts) > 8 else "N/A"
                    if src_ip != "N/A":
                        config3_src[src_ip] += 1
                    if dst_ip != "N/A":
                        config3_dst[dst_ip] += 1

print(f"\nConfig 3 - Combined:")
print(f"  Total lines:          {config3_total}")
print(f"  http_inspect removed: {config3_http}")
print(f"  Attack alerts kept:   {config3_attack}")
print(f"  SIDs detected:        {dict(config3_sids)}")

# ─────────────────────────────────────────────────────────────
# PART 3: Generate master summary
# ─────────────────────────────────────────────────────────────

print("\n" + "=" * 60)
print("PART 3: Master Summary")
print("=" * 60)

summary_path = os.path.join(BASE, "cleaned_data", "CLEANING_SUMMARY.txt")
with open(summary_path, "w") as f:
    f.write("LOG CLEANING SUMMARY\n")
    f.write("=" * 60 + "\n\n")

    f.write("PFSENSE CONFIG LOGS (firewall filterlog entries only)\n")
    f.write("-" * 60 + "\n")
    for i in range(1, 6):
        f.write(f"  config{i}_firewall_filtered.log\n")

    f.write("\nSNORT ALERT LOGS (attack SIDs 1000001-1000008 only)\n")
    f.write("-" * 60 + "\n")
    for i in range(1, 9):
        f.write(f"  config1_attack{i}_attack_only.txt\n")
        f.write(f"  config1_attack{i}_all_clean.txt\n")
    f.write(f"  config3_attack_only.txt\n")
    f.write(f"  config3_all_clean.txt\n")

    f.write("\n\nCONFIG 1 DETECTION SUMMARY\n")
    f.write("-" * 60 + "\n")
    f.write(f"{'Attack':<6} {'Type':<25} {'SID':<10} {'Alerts':<8} {'Status'}\n")
    f.write("-" * 60 + "\n")
    for atk in range(1, 9):
        info = config1_summary.get(atk, {})
        alerts = info.get("attack_alerts", 0)
        sid_name = SID_NAMES.get(1000000 + atk, "Unknown")
        status = "Detected" if alerts > 0 else "Not Detected"
        f.write(f"{atk:<6} {sid_name:<25} {1000000+atk:<10} {alerts:<8} {status}\n")

    f.write("\n\nCONFIG 3 DETECTION SUMMARY\n")
    f.write("-" * 60 + "\n")
    f.write(f"{'SID':<10} {'Type':<25} {'Alerts':<8}\n")
    f.write("-" * 60 + "\n")
    for sid in sorted(config3_sids.keys()):
        name = SID_NAMES.get(sid, "Unknown")
        f.write(f"{sid:<10} {name:<25} {config3_sids[sid]:<8}\n")

    f.write("\n\nATTACK TYPES NOT DETECTED IN CONFIG 3:\n")
    for sid, name in sorted(SID_NAMES.items()):
        if sid not in config3_sids:
            f.write(f"  - {name} (SID {sid})\n")

print(f"Summary saved to: {summary_path}")
print("\nDone.")
