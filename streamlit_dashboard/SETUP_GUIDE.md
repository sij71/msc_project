# Streamlit Dashboard — Complete Setup Guide
## Phase 4: Live Monitoring & Evaluation Dashboard

**MSc Information Technology — Research Project**

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Transfer Files to Ubuntu VM](#2-transfer-files-to-ubuntu-vm)
3. [Install Dependencies](#3-install-dependencies)
4. [Run the Dashboard](#4-run-the-dashboard)
5. [Configure pfSense Syslog Forwarding](#5-configure-pfsense-syslog-forwarding)
6. [Dashboard Pages Explained](#6-dashboard-pages-explained)
7. [Terminal Monitor (Standalone)](#7-terminal-monitor-standalone)
8. [Troubleshooting](#8-troubleshooting)

---

## 1. Prerequisites

Your Ubuntu VM (192.168.100.50) needs:

| Requirement | Check Command | Expected |
|------------|---------------|----------|
| Python 3.8+ | `python3 --version` | Python 3.8.x or higher |
| pip | `pip3 --version` | pip 20.x or higher |
| Network access to pfSense | `ping 192.168.100.1` | Replies |
| Port 8501 available | `sudo ss -tlnp \| grep 8501` | Empty (nothing listening) |

---

## 2. Transfer Files to Ubuntu VM

### Option A: Shared Folder (EVE-NG)

If your EVE-NG lab has a shared folder:

```bash
# On Ubuntu VM
cp -r /shared_folder/streamlit_dashboard ~/streamlit_dashboard
```

### Option B: SCP from Host Machine

From your **host machine** (not the VM):

```bash
scp -r streamlit_dashboard/ user@192.168.100.50:~/streamlit_dashboard/
```

### Option C: Manual Copy

If you're pasting files manually:

```bash
# On Ubuntu VM — create the directory
mkdir -p ~/streamlit_dashboard/pages
mkdir -p ~/streamlit_dashboard/utils

# Then paste each file using nano or vi
nano ~/streamlit_dashboard/app.py
# ... paste content, save, repeat for each file
```

### Option D: Copy Data Files

Your existing log files need to be in the right place:

```bash
# Create data directories on Ubuntu VM
mkdir -p ~/streamlit_dashboard/data/firewall_logs
mkdir -p ~/streamlit_dashboard/data/snort_configs
mkdir -p ~/streamlit_dashboard/data/network_ping

# Copy your cleaned log files
# (adjust paths to where your files actually are)
cp config*_firewall_filtered.log ~/streamlit_dashboard/data/firewall_logs/
cp config*_attack*_attack_only.txt ~/streamlit_dashboard/data/snort_configs/
cp config3_attack_only.txt ~/streamlit_dashboard/data/snort_configs/
cp iperf_config*.txt ~/streamlit_dashboard/data/network_ping/
cp ping_config*.txt ~/streamlit_dashboard/data/network_ping/
```

### Final Directory Structure

```
~/streamlit_dashboard/
├── app.py                              ← Main dashboard
├── live_monitor.py                     ← Terminal monitor
├── requirements.txt                    ← Python dependencies
├── SETUP_GUIDE.md                      ← This file
└── data/                               ← Your log data
    ├── firewall_logs/
    │   ├── config1_firewall_filtered.log
    │   ├── config2_firewall_filtered.log
    │   ├── config3_firewall_filtered.log
    │   ├── config4_firewall_filtered.log
    │   └── config5_firewall_filtered.log
    ├── snort_configs/
    │   ├── config1_attack1_attack_only.txt
    │   ├── config1_attack2_attack_only.txt
    │   ├── config1_attack3_attack_only.txt
    │   ├── config1_attack4_attack_only.txt
    │   ├── config1_attack5_attack_only.txt
    │   ├── config1_attack6_attack_only.txt
    │   ├── config1_attack7_attack_only.txt
    │   ├── config1_attack8_attack_only.txt
    │   └── config3_attack_only.txt
    └── network_ping/
        ├── iperf_config1.txt
        ├── iperf_config2.txt
        ├── iperf_config5.txt
        ├── ping_config1_dmz.txt
        ├── ping_config1_finance.txt
        ├── ping_config1_ubuntu.txt
        ├── ping_config2_dmz.txt
        ├── ping_config2_finance.txt
        ├── ping_config2_ubuntu.txt
        ├── ping_config5_dmz.txt
        ├── ping_config5_finance.txt
        └── ping_config5_ubuntu.txt
```

---

## 3. Install Dependencies

```bash
# Navigate to the dashboard directory
cd ~/streamlit_dashboard

# Install required packages
pip3 install -r requirements.txt

# If pip3 is not found, try:
python3 -m pip install -r requirements.txt

# Verify installation
python3 -c "import streamlit, pandas, plotly; print('All dependencies installed!')"
```

**If you get permission errors:**
```bash
pip3 install --user -r requirements.txt
```

**If you're on an older Ubuntu (18.04/20.04) with Python 3.6:**
```bash
# Upgrade Python or use:
sudo apt update && sudo apt install python3.9 python3.9-venv python3.9-distutils
python3.9 -m pip install -r requirements.txt
```

---

## 4. Run the Dashboard

### 4.1 Start the Dashboard

```bash
cd ~/streamlit_dashboard

# Basic start (accessible from localhost only)
streamlit run app.py

# Start accessible from network (so you can view from host machine)
streamlit run app.py --server.port 8501 --server.address 0.0.0.0

# Start with custom data directory
streamlit run app.py --server.port 8501 --server.address 0.0.0.0 -- --data-dir ./data
```

### 4.2 Access the Dashboard

From **inside the Ubuntu VM**:
```
http://localhost:8501
```

From your **host machine** (browser):
```
http://192.168.100.50:8501
```

### 4.3 Run as Background Service (Optional)

To keep the dashboard running even after closing the terminal:

```bash
# Using nohup
nohup streamlit run app.py --server.port 8501 --server.address 0.0.0.0 &

# Or create a systemd service:
sudo nano /etc/systemd/system/streamlit-dashboard.service
```

Paste this content:
```ini
[Unit]
Description=Streamlit Network Security Dashboard
After=network.target

[Service]
Type=simple
User=ubuntu
WorkingDirectory=/home/ubuntu/streamlit_dashboard
ExecStart=/usr/local/bin/streamlit run app.py --server.port 8501 --server.address 0.0.0.0
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Then enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable streamlit-dashboard
sudo systemctl start streamlit-dashboard
sudo systemctl status streamlit-dashboard
```

### 4.4 Set the Data Directory in the Sidebar

When the dashboard opens:
1. Look at the **left sidebar**
2. Find **"Data Configuration"**
3. Set the path to your data folder:
   - If you followed the structure above: `/home/ubuntu/streamlit_dashboard/data`
   - Or wherever your files are located

---

## 5. Configure pfSense Syslog Forwarding

For the **Live Monitoring** page to work, pfSense must send logs to your Ubuntu VM.

### Step 1: On pfSense (Web GUI)

1. Open: `http://192.168.100.1`
2. Go to: **Status → System Logs → Settings**
3. Scroll to **Remote Logging Options**
4. Check: ✅ **Enable Remote Logging**
5. **Remote Log Servers:** `192.168.100.50`
6. **Remote Syslog Contents:**
   - ✅ Everything (System Events, Firewall Events, etc.)
7. Click **Save**

### Step 2: On Ubuntu VM

```bash
# Create rsyslog config for pfSense
sudo nano /etc/rsyslog.d/pfsense.conf
```

Paste:
```
# Enable UDP syslog reception
$ModLoad imudp
$UDPServerRun 514

# Template for pfSense logs
$template pfsenseLog, "/var/log/pfsense.log"

# Log all remote messages to pfsense.log
*.* ?pfsenseLog

# Stop processing these messages (don't put in syslog)
& stop
```

Save and exit (Ctrl+X, Y, Enter).

```bash
# Restart rsyslog
sudo systemctl restart rsyslog

# Verify it's listening
sudo ss -ulnp | grep 514
# Expected: udp 0 0 0.0.0.0:514 ...

# Create the log file with correct permissions
sudo touch /var/log/pfsense.log
sudo chmod 644 /var/log/pfsense.log

# Generate test traffic (from another VM or Kali)
# Then check:
tail -f /var/log/pfsense.log
```

### Step 3: Verify on Dashboard

1. Open the dashboard
2. Go to **📡 Live Monitoring**
3. Select **"Syslog (Live) — /var/log/pfsense.log"**
4. You should see firewall events appearing in real-time

---

## 6. Dashboard Pages Explained

| Page | Purpose | Data Source |
|------|---------|-------------|
| 🏠 Overview | Summary metrics, network architecture, detection chart | All log files |
| 📡 Live Monitoring | Real-time log tailing, live attack detection | /var/log/pfsense.log |
| 🔍 Detection Analysis | Config 1 vs Config 3 detection comparison, gap analysis | Snort alert logs |
| 🔥 Firewall Analysis | Pass/Block stats, VLAN traffic, attacker breakdown | Firewall filtered logs |
| ⚡ Performance | Latency charts, packet loss, throughput comparison | Ping & iperf files |
| ⚖️ Configuration Comparison | Side-by-side 5-config comparison, RQ answers | All data |
| 🚨 Snort Deep Dive | Per-attack SID analysis, cross-SID triggering | Snort alert logs |
| 📄 Report Export | Generate tables for dissertation | All data |

---

## 7. Terminal Monitor (Standalone)

For a lightweight terminal-based live monitor (no browser needed):

```bash
# Run the terminal monitor
python3 live_monitor.py --log-path /var/log/pfsense.log --refresh 2

# Options:
#   --log-path    Path to syslog file (default: /var/log/pfsense.log)
#   --refresh     Update interval in seconds (default: 2)
#   --tail        Start from last N lines (default: 0 = all)
```

This shows:
- Real-time firewall pass/block counts
- Snort alert summary
- Recent events scrolling log
- Color-coded output (green=pass, red=block/alert)

---

## 8. Troubleshooting

### Dashboard shows "No data found"

```bash
# Check data directory exists
ls -la ~/streamlit_dashboard/data/

# Check firewall logs exist
ls -la ~/streamlit_dashboard/data/firewall_logs/

# Update the sidebar path in the dashboard to match your actual path
```

### Cannot access from host machine

```bash
# Check Ubuntu firewall
sudo ufw status
# If active, allow port 8501:
sudo ufw allow 8501/tcp

# Check Streamlit is binding to all interfaces
# In the output, look for "Network URL: http://0.0.0.0:8501"
# If it shows 127.0.0.1, use --server.address 0.0.0.0
```

### No live logs appearing

```bash
# Check rsyslog is running
sudo systemctl status rsyslog

# Check UDP 514 is open
sudo ss -ulnp | grep 514

# Check pfSense syslog config
# On pfSense GUI: Status → System Logs → Settings → Remote Logging

# Test: ping from one VLAN to another, then check:
tail -5 /var/log/pfsense.log
```

### Streamlit crashes or won't start

```bash
# Check Python version
python3 --version

# Reinstall dependencies
pip3 install --force-reinstall -r requirements.txt

# Run with verbose output
streamlit run app.py --logger.level=debug
```

### Dashboard loads but charts are empty

The data directory path in the sidebar must match where your files are. Use the **absolute path**:
```
/home/ubuntu/streamlit_dashboard/data
```

---

## Quick Start Summary

```bash
# 1. Transfer files to Ubuntu VM
scp -r streamlit_dashboard/ user@192.168.100.50:~/

# 2. SSH into Ubuntu VM
ssh user@192.168.100.50

# 3. Install dependencies
cd ~/streamlit_dashboard
pip3 install -r requirements.txt

# 4. Copy your log data
mkdir -p data/{firewall_logs,snort_configs,network_ping}
# ... copy your files to data/

# 5. Configure syslog (see Section 5)

# 6. Start dashboard
streamlit run app.py --server.port 8501 --server.address 0.0.0.0

# 7. Open browser: http://192.168.100.50:8501
```
