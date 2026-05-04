# 📡 WiFi Audit Automator v2

> **Next-Generation AI-Powered WiFi Penetration Testing Suite**
>
> GUI-based automated wireless security assessment tool with intelligent attack recommendation engine.
>
> _For authorized security assessments only. Explicit authorization is pre-verified._

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Features](#-features)
- [Architecture](#-architecture)
- [AI Attack Recommendation Engine](#-ai-attack-recommendation-engine)
- [Requirements](#-requirements)
- [Installation](#-installation)
- [Usage](#-usage)
- [Attack Modules](#-attack-modules)
- [Reporting](#-reporting)
- [Output Structure](#-output-structure)
- [Configuration](#-configuration-reference)
- [Examples](#-examples)
- [Legal Disclaimer](#-legal-disclaimer)
- [Credits](#-credits--acknowledgments)
- [License](#-license)

---

## 🎯 Overview

**WiFi Audit Automator v2** is a comprehensive, PyQt5 GUI-based wireless penetration testing suite that combines industry-standard tools (`aircrack-ng`, `hcxdumptool`, `hcxpcapngtool`, `bully`, `hashcat`, `hostapd`, `dnsmasq`) into a single, professional-grade application with an AI-powered attack recommendation engine.

Unlike traditional CLI-based tools, this version provides:

| Feature | Benefit |
|---|---|
| 🖥️ **Rich PyQt5 GUI Dashboard** | Real-time scan visualization, live logs, results management |
| 🤖 **AI Attack Recommender** | Probability-scored attack suggestions per target |
| 📊 **Professional PDF Reports** | Client-ready A4 reports with ReportLab |
| 📈 **Real-Time Visualization** | Signal strength charts, attack progress bars |
| 🧩 **Modular Architecture** | QThread-based background workers, non-blocking UI |

---

## ✨ Features

### 🔍 Smart Network Reconnaissance

- Scans 2.4GHz & 5GHz bands simultaneously
- Real-time AP table with signal strength, encryption type, channel, client count
- Configurable scan duration and minimum signal threshold
- Live scan status with progress indication

### 🤖 AI Attack Recommendation Engine

- Weighted scoring system across 4 attack vectors
- Probability estimation (0–100%) for each attack type
- Dynamic modifiers based on environmental factors:
  - WPA3 → PMKID preference
  - High signal + clients → handshake preference
  - WPS enabled → WPS PIN priority
  - Strong signal + no clients → Evil Twin recommendation
- Real-time recommendation display with progress bars

### 🛡️ Attack Modules

| Module | Technique | Stealth Level |
|---|---|---|
| Handshake Capture | 4-way handshake via deauth | ⚠️ Noisy (deauth bursts) |
| PMKID Capture | 802.11r PMKID (no deauth) | ✅ Stealth |
| WPS PIN Attack | bully + pixiewps brute-force | ⚠️ Moderate (lockout risk) |
| Evil Twin Attack | Rogue AP + captive portal | 🔴 Aggressive |

### 📄 Professional Reporting

**PDF Reports (ReportLab)** — A4 format with:
- Title page with metadata
- Executive summary with risk breakdown table
- Methodology (5-phase approach)
- Detailed findings per access point
- Statistics summary
- Security recommendations
- Legal disclaimer

**Additional Formats:**
- **HTML Reports** — Interactive CSS-styled reports
- **CSV Export** — Results in structured format
- **JSON Reports** — Machine-readable output

### 🖥️ GUI Dashboard

- Dark theme with custom Qt stylesheets
- 4-tab interface: Target Info, Live Log, Results, Reports
- Stats bar: total APs, encrypted/open networks, attacks completed
- AI recommendation panel with probability visualization
- Start/Stop controls with real-time status updates

---

## 🏗️ Architecture

```
┌────────────────────────────────────────────────────────────┐
│                    WiFi Audit Automator v2                  │
├────────────────────────────────────────────────────────────┤
│                        GUI Layer                            │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  WiFiAuditGUI (PyQt5 QMainWindow)                    │   │
│  │  ├── AP Table (QTableWidget)                         │   │
│  │  ├── Stats Bar (QLabel)                              │   │
│  │  ├── Recommendation Box (QGroupBox + QProgressBar)   │   │
│  │  ├── Live Log (QTextEdit)                            │   │
│  │  ├── Results Tab (QTableWidget)                      │   │
│  │  └── Reports Tab (PDF/HTML/CSV generation)           │   │
│  └──────────────────────────────────────────────────────┘   │
├────────────────────────────────────────────────────────────┤
│                      Worker Layer (QThread)                 │
│  ┌──────────────────────┐  ┌──────────────────────────┐    │
│  │   ScanWorker         │  │     AttackWorker         │    │
│  │  ├─ iwlist scan      │  │  ├─ _pmkid_attack()      │    │
│  │  └─ Signal parsing   │  │  ├─ _handshake_attack()  │    │
│  └──────────────────────┘  │  ├─ _wps_attack()        │    │
│                            │  └─ _evil_twin_attack()  │    │
│                            └──────────────────────────┘    │
├────────────────────────────────────────────────────────────┤
│                    Intelligence Layer                       │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  AttackRecommender                                   │   │
│  │  ├─ Weighted scoring (4 attack types)                │   │
│  │  ├─ Environmental modifiers                          │   │
│  │  └─ Probability estimation                           │   │
│  └──────────────────────────────────────────────────────┘   │
├────────────────────────────────────────────────────────────┤
│                    Reporting Layer                          │
│  ┌──────────────────────────────────────────────────────┐   │
│  │  PDFReportGenerator (ReportLab)                      │   │
│  │  ├─ Title Page                                       │   │
│  │  ├─ Executive Summary + Risk Table                   │   │
│  │  ├─ Methodology (5 phases)                           │   │
│  │  ├─ Detailed Findings                                │   │
│  │  ├─ Recommendations                                  │   │
│  │  └─ Disclaimer                                       │   │
│  └──────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────┘
```

---

## 🤖 AI Attack Recommendation Engine

The recommendation engine uses a weighted multi-factor scoring system to suggest the most effective attack for each target.

### Scoring Factors

| Factor | Weight | Description |
|---|---|---|
| Signal Strength | 30% | Stronger signals yield higher scores |
| Encryption Type | 25% | WPA2 vs WPA3 vs WEP preferences |
| WPS Enabled | 20% | WPS availability boosts WPS PIN score |
| Client Count | 15% | More clients = better handshake chance |
| Channel Width | 10% | HT40/HT80 channels affect reliability |

### Attack Scoring Matrix

| Attack | Best Conditions | Score Range |
|---|---|---|
| PMKID | WPA3/WPA2, 802.11r, any signal | 0–95 |
| Handshake | WPA2, strong signal, 2+ clients | 0–92 |
| WPS PIN | WPS enabled, WPA2, strong signal | 0–88 |
| Evil Twin | Strong signal, 0–1 clients, open/WPA2 | 0–85 |

### Dynamic Modifiers

```python
if encryption == "WPA3":
    pmkid_score += 25  # PMKID works on most WPA3 routers
if encryption == "WPA2" and signal > -65:
    handshake_score += 20  # Strong WPA2 signal ideal for handshake
if wps_enabled:
    wps_score += 30  # WPS available = easy win
if client_count >= 2 and encryption == "WPA2":
    handshake_score += 15  # Active clients increase success rate
if signal > -60 and client_count <= 1:
    evil_twin_score += 25  # Strong signal, few clients = good ET target
```

---

## 💻 Requirements

### Hardware

- Wireless adapter supporting **monitor mode** and **packet injection**
- Recommended adapters:
  - Alfa AWUS036ACH
  - Alfa AWUS036ACM
  - TP-Link TL-WN722N v1/v2
  - Panda PAU09
- Verify compatibility: `iwconfig` or `iw list | grep "Monitor"`

### Software (Kali Linux / Debian-based)

```bash
# System packages
sudo apt update && sudo apt install -y \
    aircrack-ng \
    hcxdumptool \
    hcxpcapngtool \
    hcxtools \
    bully \
    pixiewps \
    hashcat \
    hostapd \
    dnsmasq \
    wireless-tools \
    net-tools \
    python3-pyqt5 \
    python3-pyqt5.qtchart \
    python3-pip

# Python packages
pip3 install reportlab psutil
```

### Python Dependencies

| Package | Version |
|---|---|
| PyQt5 | >= 5.15 |
| reportlab | >= 4.0 |
| psutil | >= 5.9 |
| dataclasses | Python 3.6 compat |

---

## 📥 Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/wifi-audit-automator-v2.git
cd wifi-audit-automator-v2

# Make executable
chmod +x wifi_audit_automator_v2.py

# Install dependencies (auto-checked on launch)
# Or manually:
sudo apt update && sudo apt install -y python3-pyqt5 python3-pyqt5.qtchart python3-pip
pip3 install reportlab psutil
sudo apt install -y aircrack-ng hcxdumptool hcxpcapngtool hcxtools bully pixiewps hashcat hostapd dnsmasq wireless-tools
```

---

## 🚀 Usage

### Launch the GUI

```bash
# Auto root escalation — script re-executes with sudo if needed
python3 wifi_audit_automator_v2.py
```

### GUI Workflow

1. **Select Interface** → Choose your wireless interface from the dropdown
2. **Start Scan** → Click "Start Scan" to enumerate nearby access points
3. **Review AI Recommendations** → Check the recommendation panel for suggested attacks with probabilities
4. **Select Target** → Click an AP in the table to highlight it
5. **Choose Attack** → Click one of the attack buttons (PMKID, Handshake, WPS, Evil Twin)
6. **Monitor Progress** → Watch live log and progress bars
7. **Export Results** → Generate PDF report, HTML report, or CSV export

### Command-Line Arguments _(Planned)_

```bash
# Direct attack mode
python3 wifi_audit_automator_v2.py --interface wlan0 --auto

# Generate report from existing captures
python3 wifi_audit_automator_v2.py --report-from captures/report_2026-05-03.json
```

---

## 🛠️ Attack Modules

### 1️⃣ PMKID Attack

- **Tool:** `hcxdumptool` + `hcxpcapngtool`
- **Stealth:** ✅ Passive (no deauth)
- **Technique:** Capture PMKID from 802.11r capable routers
- **Cracking:** `hashcat -m 22000` with wordlist
- **Time:** ~10–20 seconds per target

```python
hcxdumptool -o capture.pcapng -i wlan0mon --filterlist=targets.txt --filtermode=2
hcxpcapngtool -o hash.22000 capture.pcapng
hashcat -m 22000 hash.22000 wordlist.txt
```

### 2️⃣ Handshake Attack

- **Tool:** `airodump-ng` + `aireplay-ng`
- **Stealth:** ⚠️ Noisy (deauth bursts)
- **Technique:** Capture WPA/WPA2 4-way handshake
- **Cracking:** `aircrack-ng` with wordlist
- **Time:** ~30–60 seconds per target

```bash
airodump-ng -c CHANNEL --bssid BSSID -w capture wlan0mon
aireplay-ng -0 DEAUTH_COUNT -a BSSID wlan0mon
# Handshake auto-detected by airodump-ng
```

### 3️⃣ WPS PIN Attack

- **Tool:** `bully` + `pixiewps`
- **Stealth:** ⚠️ Moderate (lockout risk after 3–5 attempts)
- **Technique:** Brute-force WPS PIN → recover PSK directly
- **Time:** ~2–120 minutes depending on PIN

```bash
bully -b BSSID -c CHANNEL -L -F -B wlan0mon
# pixiewps used for offline computation if supported
```

### 4️⃣ Evil Twin Attack

- **Tool:** `hostapd` + `dnsmasq` + custom HTTP server
- **Stealth:** 🔴 Aggressive (rogue AP broadcast)
- **Technique:** Captive portal credential harvesting
- **Time:** Indefinite (until victim connects)

```
Workflow:
1. Deauth clients from real AP
2. Start hostapd with cloned SSID
3. Start dnsmasq DHCP server
4. Start HTTP captive portal server
5. Log credentials on form submission
```

---

## 📄 Reporting

### PDF Report Structure

| Section | Content |
|---|---|
| Title Page | Tool name, date, operator, target info |
| Executive Summary | Overview, total APs found, attacks performed, credentials cracked |
| Risk Breakdown Table | AP name, BSSID, encryption, risk level (Critical/High/Medium/Low), recommendation |
| Methodology | 5-phase approach: Reconnaissance, Scanning, Vulnerability Assessment, Exploitation, Reporting |
| Detailed Findings | Per-AP analysis: attack type, capture status, cracking result, technical details |
| Statistics | Total APs by encryption type, attack success rates, time elapsed |
| Recommendations | Remediation steps: WPA3 migration, disable WPS, enable PMF, strong passwords |
| Disclaimer | Legal notice, authorized use only |

### Report Formats

| Format | Output Path |
|---|---|
| PDF | `reports/wifi_audit_report_YYYY-MM-DD_HH-MM.pdf` |
| HTML | `reports/wifi_audit_report_YYYY-MM-DD_HH-MM.html` |
| CSV | `results/wifi_audit_results_YYYY-MM-DD_HH-MM.csv` |
| JSON | `captures/report_YYYY-MM-DD_HH-MM.json` |

---

## 📁 Output Structure

```
wifi-audit-automator-v2/
├── wifi_audit_automator_v2.py    # Main application
├── requirements.txt               # Python dependencies
├── README.md                      # This file
├── assets/
│   └── logo.png                   # Report branding (optional)
├── captures/
│   ├── AA_BB_CC_DD_EE_FF_handshake.cap
│   ├── AA_BB_CC_DD_EE_FF_handshake.22000
│   ├── AA_BB_CC_DD_EE_FF_pmkid.22000
│   └── report_2026-05-03_14-30.json
├── reports/
│   ├── wifi_audit_report_2026-05-03_14-30.pdf
│   └── wifi_audit_report_2026-05-03_14-30.html
├── results/
│   └── wifi_audit_results_2026-05-03_14-30.csv
├── logs/
│   └── wifi_audit_2026-05-03.log
└── tmp/                           # Runtime temp files
    ├── hostapd.conf
    ├── dnsmasq.conf
    └── captive_portal/
        ├── index.html
        └── style.css
```

---

## 🏴 Configuration Reference

| Config Option | Default | Description |
|---|---|---|
| `SCAN_DURATION` | 15s | Time to listen for AP beacons |
| `HANDSHAKE_TIMEOUT` | 60s | Max wait for 4-way handshake |
| `PMKID_TIMEOUT` | 20s | Max wait for PMKID capture |
| `WPS_TIMEOUT` | 120s | Max WPS PIN attempts |
| `DEAUTH_COUNT` | 5 | Number of deauth bursts |
| `MIN_SIGNAL` | -85 dBm | Minimum signal strength to display |
| `REPORT_OUTPUT_DIR` | `./reports` | PDF/HTML report output directory |
| `CAPTURE_DIR` | `./captures` | PCAP/hash file storage |
| `RESULT_DIR` | `./results` | CSV/JSON output directory |
| `LOGGING_ENABLED` | `True` | File logging toggle |

---

## 📝 Examples

### Basic Audit Workflow

```bash
# Launch GUI
python3 wifi_audit_automator_v2.py

# In GUI:
# 1. Select wlan0 from interface dropdown
# 2. Click "Start Scan" → wait 15 seconds
# 3. View AI recommendations in the right panel
# 4. Select a target AP from the table
# 5. Click "PMKID Attack" or "Handshake Attack"
# 6. Monitor progress in the Live Log tab
# 7. View results in the Results tab
# 8. Click "Export PDF Report" from Reports tab
```

### Full Assessment Pipeline

```
1. Scan & Recon
   └─ ScanWorker scans for 15s → populates AP table

2. AI Recommendations
   └─ AttackRecommender scores each AP → displays top 3 attacks

3. Automated Attacks
   └─ User selects AP → AttackWorker runs chosen attack
      ├── PMKID:      ~15s
      ├── Handshake:  ~45s
      ├── WPS:        ~120s
      └── Evil Twin:  indefinite

4. Reporting
   └─ PDFReportGenerator → full PDF + HTML + CSV export
```

### Lab Testing

```bash
# Test in an isolated environment
# 1. Set up a test AP (old router or Raspberry Pi)
# 2. Use monitor-mode compatible adapter
# 3. Run in a Faraday cage or air-gapped network

python3 wifi_audit_automator_v2.py
# Quick test: scan → select test AP → handshake capture → verify .cap file
```

### Lab Testing Scenarios

| Scenario | Setup | Expected Outcome |
|---|---|---|
| Handshake Capture | Router + 1 connected client | `.cap` file in `captures/` |
| PMKID Capture | Router with 802.11r enabled | `.22000` hash file |
| WPS PIN Attack | Router with WPS enabled | PSK (or lockout) |
| Evil Twin | Any target | Credentials on form submit |
| PDF Report | Any scan results | Professional A4 PDF |

---

## ⚠️ Legal Disclaimer

> **WiFi Audit Automator v2 is intended ONLY for:**
>
> ✅ Authorized penetration testing with explicit written consent  
> ✅ Security research on your own devices and networks  
> ✅ CTF competitions and educational lab environments  
> ✅ Bug bounty hunting within authorized scope

**Unauthorized use of this tool against networks or devices you do not own or have explicit permission to test is illegal and may result in:**

- ⚖️ Criminal charges under the Computer Fraud and Abuse Act (CFAA) and similar laws worldwide
- 💰 Civil liability and damages
- 🚫 Permanent banning from platforms and networks

_The author(s) assume no liability for misuse of this tool. Users are responsible for complying with all applicable local, state, and federal laws and regulations._

---

## 🙏 Credits & Acknowledgments

### Built With

| Tool | Purpose | Link |
|---|---|---|
| PyQt5 | GUI framework | [riverbankcomputing.com](https://riverbankcomputing.com) |
| ReportLab | PDF generation | [reportlab.com](https://reportlab.com) |
| aircrack-ng | Handshake capture & cracking | [aircrack-ng.org](https://aircrack-ng.org) |
| hcxtools | PMKID capture & conversion | [github.com/ZerBea/hcxtools](https://github.com/ZerBea/hcxtools) |
| hashcat | GPU-accelerated password cracking | [hashcat.net](https://hashcat.net) |
| bully | WPS brute-force | [github.com/aanarchyy/bully](https://github.com/aanarchyy/bully) |
| hostapd | Rogue AP (Evil Twin) | [w1.fi/hostapd](https://w1.fi/hostapd) |

### Inspiration & References

- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- WiFi Security Research Papers
- Kali Linux Wireless Penetration Testing

---

## 📬 Contact & Contributions

- **Issues:** [GitHub Issues](https://github.com/yourusername/wifi-audit-automator-v2/issues)
- **Pull Requests:** Welcome! Please follow the existing code style.
- **Security Disclosures:** Report vulnerabilities via email.

---

## 📄 License

```
MIT License

Copyright (c) 2026 WiFi Audit Automator

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

<div align="center">

**WiFi Audit Automator v2** — Empowering authorized security professionals with intelligent, automated WiFi assessment tools.

_Use responsibly. Stay legal. Hack ethically._

</div>
