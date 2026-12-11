"""Passive WiFi discovery using operating-system tools.

Supported sources:
- Termux:API: ``termux-wifi-scaninfo``
- NetworkManager: ``nmcli``
- Linux wireless tools: ``iw`` and ``iwlist``

This module does not use monitor mode, packet injection, deauthentication,
handshake capture, or password cracking.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass
from typing import Any, Optional

from .common import Colors, command_exists, is_termux, run_command, safe_int


@dataclass
class WifiNetwork:
    ssid: str
    bssid: str
    channel: Optional[int]
    frequency_mhz: Optional[int]
    signal_dbm: Optional[int]
    signal_percent: Optional[int]
    security: str
    source: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def frequency_to_channel(frequency_mhz: Optional[int]) -> Optional[int]:
    if not frequency_mhz:
        return None
    if 2412 <= frequency_mhz <= 2472:
        return (frequency_mhz - 2407) // 5
    if frequency_mhz == 2484:
        return 14
    if 5000 <= frequency_mhz <= 5900:
        return (frequency_mhz - 5000) // 5
    if 5955 <= frequency_mhz <= 7115:
        return (frequency_mhz - 5950) // 5
    return None


def normalize_security(value: Any) -> str:
    text = str(value or "").upper()
    if not text or text in {"--", "NONE", "OPEN"}:
        return "Open"
    labels: list[str] = []
    if "WPA3" in text or "SAE" in text:
        labels.append("WPA3")
    if "WPA2" in text or "RSN" in text:
        labels.append("WPA2")
    if re.search(r"\bWPA\b", text) and "WPA2" not in text and "WPA3" not in text:
        labels.append("WPA")
    if "WEP" in text:
        labels.append("WEP")
    if "802.1X" in text or "EAP" in text:
        labels.append("Enterprise")
    if "TKIP" in text:
        labels.append("TKIP")
    if "CCMP" in text or "AES" in text:
        labels.append("AES/CCMP")
    if "WPS" in text:
        labels.append("WPS")
    return " + ".join(dict.fromkeys(labels)) if labels else str(value)


def _signal_percent_from_dbm(dbm: Optional[int]) -> Optional[int]:
    if dbm is None:
        return None
    return max(0, min(100, int((dbm + 100) * 2)))


def parse_termux_scan(payload: str) -> list[WifiNetwork]:
    """Parse JSON returned by termux-wifi-scaninfo."""
    data = json.loads(payload)
    if isinstance(data, dict):
        # Some versions wrap results or return an error object.
        data = data.get("networks") or data.get("results") or []
    networks: list[WifiNetwork] = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        frequency = safe_int(item.get("frequency_mhz") or item.get("frequency"))
        signal = safe_int(item.get("rssi") or item.get("level") or item.get("signal_dbm"))
        networks.append(
            WifiNetwork(
                ssid=str(item.get("ssid") or "<hidden>"),
                bssid=str(item.get("bssid") or "Unknown"),
                channel=safe_int(item.get("channel")) or frequency_to_channel(frequency),
                frequency_mhz=frequency,
                signal_dbm=signal,
                signal_percent=_signal_percent_from_dbm(signal),
                security=normalize_security(item.get("capabilities") or item.get("security")),
                source="Termux:API",
            )
        )
    return networks


def _split_nmcli_line(line: str) -> list[str]:
    """Split nmcli terse output while respecting escaped colons."""
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for char in line:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(char)
    fields.append("".join(current))
    return fields


def parse_nmcli_scan(payload: str) -> list[WifiNetwork]:
    networks: list[WifiNetwork] = []
    for line in payload.splitlines():
        if not line.strip():
            continue
        fields = _split_nmcli_line(line)
        while len(fields) < 6:
            fields.append("")
        ssid, bssid, channel, frequency, signal, security = fields[:6]
        freq_match = re.search(r"(\d+)", frequency)
        frequency_mhz = safe_int(freq_match.group(1)) if freq_match else None
        signal_percent = safe_int(signal)
        networks.append(
            WifiNetwork(
                ssid=ssid or "<hidden>",
                bssid=bssid or "Unknown",
                channel=safe_int(channel) or frequency_to_channel(frequency_mhz),
                frequency_mhz=frequency_mhz,
                signal_dbm=None,
                signal_percent=signal_percent,
                security=normalize_security(security),
                source="NetworkManager (nmcli)",
            )
        )
    return networks


def parse_iw_scan(payload: str) -> list[WifiNetwork]:
    networks: list[WifiNetwork] = []
    blocks = re.split(r"(?m)^BSS\s+", payload)
    for block in blocks[1:]:
        bssid_match = re.match(r"([0-9a-fA-F:]{17})", block)
        ssid_match = re.search(r"(?m)^\s*SSID:\s*(.*)$", block)
        freq_match = re.search(r"(?m)^\s*freq:\s*(\d+)", block)
        signal_match = re.search(r"(?m)^\s*signal:\s*(-?\d+(?:\.\d+)?)\s*dBm", block)
        channel_match = re.search(r"DS Parameter set:\s*channel\s*(\d+)", block)
        security_parts: list[str] = []
        if "RSN:" in block:
            security_parts.append("WPA2")
        if "WPA:" in block:
            security_parts.append("WPA")
        if "SAE" in block:
            security_parts.append("WPA3")
        if "WEP" in block:
            security_parts.append("WEP")
        if "WPS:" in block:
            security_parts.append("WPS")
        frequency = safe_int(freq_match.group(1)) if freq_match else None
        signal = safe_int(signal_match.group(1)) if signal_match else None
        networks.append(
            WifiNetwork(
                ssid=(ssid_match.group(1).strip() if ssid_match else "") or "<hidden>",
                bssid=bssid_match.group(1) if bssid_match else "Unknown",
                channel=(safe_int(channel_match.group(1)) if channel_match else None)
                or frequency_to_channel(frequency),
                frequency_mhz=frequency,
                signal_dbm=signal,
                signal_percent=_signal_percent_from_dbm(signal),
                security=normalize_security(" ".join(security_parts)),
                source="iw",
            )
        )
    return networks


def parse_iwlist_scan(payload: str) -> list[WifiNetwork]:
    networks: list[WifiNetwork] = []
    cells = re.split(r"(?m)^\s*Cell\s+\d+\s+-\s+Address:\s*", payload)
    for cell in cells[1:]:
        bssid_match = re.match(r"([0-9a-fA-F:]{17})", cell)
        ssid_match = re.search(r'ESSID:"([^"]*)"', cell)
        channel_match = re.search(r"Channel:(\d+)", cell)
        freq_match = re.search(r"Frequency:(\d+(?:\.\d+)?)\s*GHz", cell)
        signal_match = re.search(r"Signal level=(-?\d+)\s*dBm", cell)
        quality_match = re.search(r"Quality=(\d+)/(\d+)", cell)
        security_parts: list[str] = []
        if "WPA2" in cell:
            security_parts.append("WPA2")
        if re.search(r"IE:\s*WPA Version 1", cell):
            security_parts.append("WPA")
        if "WPA3" in cell or "SAE" in cell:
            security_parts.append("WPA3")
        if "Encryption key:on" in cell and not security_parts:
            security_parts.append("WEP")
        frequency = int(float(freq_match.group(1)) * 1000) if freq_match else None
        signal = safe_int(signal_match.group(1)) if signal_match else None
        quality = None
        if quality_match and int(quality_match.group(2)):
            quality = int(int(quality_match.group(1)) * 100 / int(quality_match.group(2)))
        networks.append(
            WifiNetwork(
                ssid=(ssid_match.group(1) if ssid_match else "") or "<hidden>",
                bssid=bssid_match.group(1) if bssid_match else "Unknown",
                channel=safe_int(channel_match.group(1)) if channel_match else frequency_to_channel(frequency),
                frequency_mhz=frequency,
                signal_dbm=signal,
                signal_percent=quality if quality is not None else _signal_percent_from_dbm(signal),
                security=normalize_security(" ".join(security_parts)),
                source="iwlist",
            )
        )
    return networks


def _deduplicate(networks: list[WifiNetwork]) -> list[WifiNetwork]:
    unique: dict[str, WifiNetwork] = {}
    for network in networks:
        key = network.bssid.lower() if network.bssid != "Unknown" else f"{network.ssid}|{network.channel}"
        existing = unique.get(key)
        if existing is None or (network.signal_percent or -1) > (existing.signal_percent or -1):
            unique[key] = network
    return sorted(unique.values(), key=lambda item: item.signal_percent or -1, reverse=True)


def scan_wifi() -> tuple[list[WifiNetwork], list[str]]:
    """Scan using the best available supported method.

    Returns ``(networks, messages)``. Messages explain permission or hardware
    limitations instead of pretending a scan succeeded.
    """
    messages: list[str] = []

    if is_termux():
        if command_exists("termux-wifi-scaninfo"):
            for attempt in range(2):
                result = run_command(["termux-wifi-scaninfo"], timeout=30)
                if result.ok and result.stdout.strip():
                    try:
                        networks = parse_termux_scan(result.stdout)
                        if networks:
                            return _deduplicate(networks), messages
                    except (json.JSONDecodeError, TypeError, ValueError) as exc:
                        messages.append(f"Could not parse Termux:API WiFi output: {exc}")
                        break
                else:
                    detail = (result.stderr or result.stdout).strip()
                    messages.append(f"Termux WiFi scan failed: {detail or 'no output'}")
                    break
                if attempt == 0:
                    # Android throttles scans and may first return an empty cache.
                    time.sleep(3)

            messages.append(
                "Termux:API returned no scan results. Turn WiFi and Location ON, "
                "grant Location permission to the Termux:API app (Allow all the time if offered), "
                "wait 30 seconds, then retry. Android throttles WiFi scans."
            )
            if command_exists("termux-wifi-connectioninfo"):
                current = run_command(["termux-wifi-connectioninfo"], timeout=15)
                try:
                    data = json.loads(current.stdout) if current.ok else {}
                except json.JSONDecodeError:
                    data = {}
                if isinstance(data, dict) and data.get("ssid"):
                    messages.append(
                        "Current connection is visible: "
                        f"SSID={data.get('ssid')}, BSSID={data.get('bssid', 'Unknown')}, "
                        f"RSSI={data.get('rssi', 'Unknown')} dBm, IP={data.get('ip', 'Unknown')}. "
                        "This confirms WiFi is connected; the missing part is scan permission/results."
                    )
        else:
            messages.append(
                "termux-wifi-scaninfo is missing. Install the Termux:API Android app, "
                "run bash install.sh, grant location permission, and enable WiFi + Location."
            )
        messages.append("Android normally blocks monitor mode and packet injection in Termux; this toolkit does not require them.")
        return [], messages

    if command_exists("nmcli"):
        result = run_command(
            ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "yes"],
            timeout=35,
        )
        if result.ok:
            networks = parse_nmcli_scan(result.stdout)
            if networks:
                return _deduplicate(networks), messages
            messages.append("NetworkManager returned no WiFi networks.")
        else:
            messages.append(f"nmcli scan failed: {(result.stderr or result.stdout).strip()}")

    if command_exists("iw"):
        interfaces_result = run_command(["iw", "dev"], timeout=10)
        interfaces = re.findall(r"(?m)^\s*Interface\s+(\S+)", interfaces_result.stdout)
        for interface in interfaces:
            result = run_command(["iw", "dev", interface, "scan"], timeout=35)
            if result.ok:
                networks = parse_iw_scan(result.stdout)
                if networks:
                    return _deduplicate(networks), messages
            else:
                messages.append(
                    f"iw scan on {interface} failed: {(result.stderr or result.stdout).strip()} "
                    "You may need sudo or NetworkManager permission."
                )

    if command_exists("iwlist"):
        result = run_command(["iwlist", "scan"], timeout=35)
        if result.ok:
            networks = parse_iwlist_scan(result.stdout)
            if networks:
                return _deduplicate(networks), messages
        else:
            messages.append(f"iwlist scan failed: {(result.stderr or result.stdout).strip()}")

    if not messages:
        messages.append("No supported WiFi scanner was found. Run bash install.sh or install NetworkManager/wireless-tools.")
    return [], messages


def display_networks(networks: list[WifiNetwork], messages: Optional[list[str]] = None) -> None:
    for message in messages or []:
        print(f"{Colors.YELLOW}[!] {message}{Colors.RESET}")
    if not networks:
        print(f"{Colors.RED}No WiFi networks could be displayed.{Colors.RESET}")
        return

    print(f"\nFound {Colors.BOLD}{len(networks)}{Colors.RESET} network(s):\n")
    header = f"{'#':<4}{'SSID':<28}{'BSSID':<19}{'CH':<6}{'Signal':<14}{'Security'}"
    print(f"{Colors.BOLD}{header}{Colors.RESET}")
    print("-" * len(header))
    for index, network in enumerate(networks, 1):
        signal = "Unknown"
        if network.signal_dbm is not None and network.signal_percent is not None:
            signal = f"{network.signal_dbm} dBm/{network.signal_percent}%"
        elif network.signal_percent is not None:
            signal = f"{network.signal_percent}%"
        elif network.signal_dbm is not None:
            signal = f"{network.signal_dbm} dBm"
        security_color = Colors.RED if network.security in {"Open", "WEP"} else Colors.GREEN
        print(
            f"{index:<4}{network.ssid[:27]:<28}{network.bssid[:18]:<19}"
            f"{str(network.channel or '-'):<6}{signal:<14}"
            f"{security_color}{network.security}{Colors.RESET}"
        )
