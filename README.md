# 🛡️ msc_project — Integrated Network Security Framework

**MSc Information Technology — Research Project**

*Design and Prototype Implementation of an Integrated Network Security Framework
Using Firewalls, VLANs, and IDS/IPS for Enterprise Environments*

This repository contains the log-cleaning pipeline and the Phase 4 **Streamlit dashboard**
used to analyse network security configurations (pfSense firewall + Snort IDS) across an
EVE‑NG lab with multiple VLANs.

---

## 📁 Project Structure

```
msc_project/
├── clean_logs.py                    # Script that cleans raw pfSense & Snort logs
├── cleaned_data/                    # Output of clean_logs.py
│   ├── CLEANING_SUMMARY.txt
│   ├── network_ping_data/           # Ping & iperf performance results
│   ├── pfsense_config_logs/         # Filtered firewall logs (config 1–5)
│   └── snort_alert_logs/            # Attack-only Snort alerts (SID 1000001–1000008)
└── streamlit_dashboard/             # Phase 4 live monitoring & evaluation dashboard
    ├── app.py                       # Main Streamlit dashboard (run this)
    ├── live_monitor.py              # Terminal-based live monitor
    ├── requirements.txt             # Python package requirements
    ├── SETUP_GUIDE.md               # Detailed end-to-end setup guide
    └── data/                        # Cleaned logs bundled for the dashboard
        ├── firewall_logs/           # config1–5 firewall filtered logs
        ├── network_ping/            # ping & iperf performance files
        └── snort_configs/           # attack-only Snort alert files
```

---

## 🚀 Quick Start — Virtual Environment + Streamlit Dashboard

The dashboard needs only a small set of packages: **streamlit, pandas, plotly, watchdog**.

### 1. Prerequisites

| Requirement | Check command | Expected |
|-------------|---------------|----------|
| Python 3.8+ | `python3 --version` | `Python 3.8.x` or higher |
| pip | `python3 -m pip --version` | Installed (ships with Python 3.4+) |
| Git (optional) | `git --version` | Installed |

### 2. Create a virtual environment (venv)

**macOS / Linux:**

```bash
cd streamlit_dashboard
python3 -m venv venv
source venv/bin/activate
```

**Windows (PowerShell):**

```powershell
cd streamlit_dashboard
py -m venv venv
venv\Scripts\activate
```

When the virtual environment is active, your terminal prompt should be prefixed with `(venv)`.

### 3. Upgrade pip (recommended)

```bash
python -m pip install --upgrade pip
```

### 4. Install the Streamlit dashboard packages

```bash
pip install -r requirements.txt
```

`requirements.txt` installs the following:

| Package | Version | Purpose |
|---------|---------|---------|
| `streamlit` | >= 1.30.0 | Web dashboard framework |
| `pandas` | >= 2.0.0 | Data manipulation & log parsing |
| `plotly` | >= 5.18.0 | Interactive charts |
| `watchdog` | >= 3.0.0 | File monitoring for live updates |

Or install them manually:

```bash
pip install streamlit pandas plotly watchdog
```

### 5. Verify the installation

```bash
python -c "import streamlit, pandas, plotly, watchdog; print('All packages installed OK ✔')"
streamlit version
```

### 6. Run the dashboard

```bash
# From inside the streamlit_dashboard/ folder (with venv activated)
streamlit run app.py --server.port 8501 --server.address 0.0.0.0
```

Then open **http://localhost:8501** in your browser
(or `http://<your-machine-ip>:8501` from another machine on the network).

### 7. (Optional) Terminal-based live monitor

For lightweight monitoring without a browser:

```bash
python live_monitor.py --log-path /var/log/pfsense.log --refresh 2
```

### 8. Deactivate the virtual environment

```bash
deactivate
```

---

## 📖 Full Lab Setup (Ubuntu VM)

For the complete end‑to‑end setup — transferring files to your Ubuntu VM, installing
dependencies there, configuring pfSense **syslog forwarding** for live data, plus
troubleshooting — see the **[Dashboard Setup Guide](streamlit_dashboard/SETUP_GUIDE.md)**.

---

## 🧹 Cleaning Raw Logs (Optional)

[`clean_logs.py`](clean_logs.py) extracts pfSense `filterlog` entries and attack‑only Snort
alerts (SID `1000001`–`1000008`) from the raw lab logs and writes them to `cleaned_data/`.

The dashboard already ships with cleaned data under [`streamlit_dashboard/data/`](streamlit_dashboard/data/),
so you only need to run this script if you regenerate the logs.

```bash
python clean_logs.py
```

> **Note:** `clean_logs.py` has a hard‑coded `BASE` path pointing at the original lab
> workspace (`/home/work/.openclaw/workspace/project_files`). Update it in the script if you
> need to re-process raw logs from a different location.

---

## 🔑 Reproducing the Dashboard Data

The `data/` folders contain the cleaned log files produced from the EVE‑NG lab experiments.
The dashboard reads these files at startup and also watches them for new entries (via
`watchdog`) when running in live‑monitoring mode.
