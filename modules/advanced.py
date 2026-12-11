"""Safe v1.1 additions: selection audit, signal/channel, devices, QR,
password generation, speed/DNS tests, and local history comparison.
"""

from __future__ import annotations

import json
import secrets
import string
import time
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from typing import Any, Optional

from .common import CONFIG_DIR, REPORTS_DIR, Colors, print_key_values
from .device_discovery import discover_devices
from .network_analyzer import current_wifi_info, dns_lookup, gateway_detection, ping_host, tcp_connect
from .security_audit import audit_network
from .wifi_scanner import WifiNetwork, scan_wifi


HISTORY_PATH = CONFIG_DIR / "scan_history.json"
KNOWN_DEVICES_PATH = CONFIG_DIR / "known_devices.json"

# Small offline OUI sample. Unknown/randomized MACs are labelled honestly.
OUI_VENDORS = {
    "b4:0f:3b": "Router/access-point vendor (OUI b4:0f:3b)",
    "00:1a:2b": "Network device",
    "00:25:9c": "Cisco-Linksys",
    "00:50:f2": "Microsoft",
    "3c:5a:b4": "Google",
    "f4:f5:d8": "Google",
    "ac:bc:32": "Apple",
    "f0:18:98": "Apple",
    "dc:a6:32": "Raspberry Pi",
    "b8:27:eb": "Raspberry Pi",
    "00:17:88": "Philips Hue",
    "ec:fa:bc": "Espressif / IoT",
    "24:6f:28": "Espressif / IoT",
    "30:ae:a4": "Espressif / IoT",
}


def vendor_for_mac(mac: str) -> str:
    normalized = (mac or "").lower()
    if normalized in {"", "unknown"}:
        return "Unknown"
    try:
        first_octet = int(normalized.split(":")[0], 16)
    except (ValueError, IndexError):
        return "Unknown"
    if first_octet & 0x02:
        return "Randomized/private MAC"
    return OUI_VENDORS.get(normalized[:8], "Unknown vendor")


def enrich_devices(devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    gateway = gateway_detection().get("address")
    enriched = []
    for device in devices:
        item = dict(device)
        item["vendor"] = vendor_for_mac(str(item.get("mac", "")))
        if gateway and item.get("ip") == gateway:
            item["role"] = "gateway/router"
        enriched.append(item)
    return enriched


def _load_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def save_scan_history(networks: list[WifiNetwork]) -> dict[str, Any]:
    history = _load_json(HISTORY_PATH, [])
    if not isinstance(history, list):
        history = []
    previous = history[-1] if history else None
    entry = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "networks": [network.to_dict() for network in networks],
    }
    history.append(entry)
    _save_json(HISTORY_PATH, history[-50:])

    changes: dict[str, Any] = {"previous_scan_found": bool(previous)}
    if previous:
        old = {item.get("bssid"): item for item in previous.get("networks", [])}
        new = {item.get("bssid"): item for item in entry["networks"]}
        changes["new_bssids"] = sorted(set(new) - set(old))
        changes["disappeared_bssids"] = sorted(set(old) - set(new))
        changes["security_changes"] = [
            {
                "ssid": new[bssid].get("ssid"),
                "bssid": bssid,
                "before": old[bssid].get("security"),
                "after": new[bssid].get("security"),
            }
            for bssid in set(old) & set(new)
            if old[bssid].get("security") != new[bssid].get("security")
        ]
    return {"saved": str(HISTORY_PATH), "scan_count": len(history[-50:]), "changes": changes}


def check_new_devices(devices: list[dict[str, Any]], update_known: bool = False) -> dict[str, Any]:
    known = _load_json(KNOWN_DEVICES_PATH, {})
    if not isinstance(known, dict):
        known = {}
    current = {}
    for device in devices:
        mac = str(device.get("mac", "")).lower()
        key = mac if mac and mac != "unknown" else str(device.get("ip"))
        current[key] = device
    new_keys = sorted(set(current) - set(known))
    result = {
        "known_device_count_before": len(known),
        "current_device_count": len(current),
        "new_devices": [current[key] for key in new_keys],
        "known_devices_updated": update_known,
    }
    if update_known:
        known.update(current)
        _save_json(KNOWN_DEVICES_PATH, known)
    return result


def channel_recommendation(networks: list[WifiNetwork]) -> dict[str, Any]:
    counts_24 = Counter(n.channel for n in networks if n.channel and n.channel <= 14)
    counts_5 = Counter(n.channel for n in networks if n.channel and 32 <= n.channel <= 177)
    # 2.4 GHz channels overlap; score 1/6/11 by nearby-channel load.
    scores_24 = {}
    for candidate in (1, 6, 11):
        scores_24[candidate] = sum(
            count * max(0, 5 - abs(channel - candidate))
            for channel, count in counts_24.items()
        )
    best_24 = min(scores_24, key=scores_24.get)
    candidates_5 = [36, 40, 44, 48, 149, 153, 157, 161]
    best_5 = min(candidates_5, key=lambda channel: counts_5.get(channel, 0))
    return {
        "visible_network_count": len(networks),
        "channel_counts_2_4_ghz": dict(sorted(counts_24.items())),
        "channel_counts_5_ghz": dict(sorted(counts_5.items())),
        "recommended_2_4_ghz_channel": best_24,
        "recommended_5_ghz_channel": best_5,
        "note": "Prefer 5 GHz/6 GHz when devices support it. Re-scan at different times before changing router settings.",
    }


def selected_network_audit(network: WifiNetwork, networks: list[WifiNetwork]) -> dict[str, Any]:
    return {
        "network": network.to_dict(),
        "audit": audit_network(network),
        "channel_recommendation": channel_recommendation(networks),
        "safe_note": "Detailed audit only. No password guessing or connection attempts were made.",
    }


def signal_history(samples: int = 5, delay_seconds: float = 2.0) -> dict[str, Any]:
    samples = max(1, min(samples, 20))
    readings: list[dict[str, Any]] = []
    for index in range(samples):
        networks, messages = scan_wifi()
        readings.append(
            {
                "sample": index + 1,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "networks": [network.to_dict() for network in networks],
                "messages": messages,
            }
        )
        if index + 1 < samples:
            time.sleep(delay_seconds)

    by_bssid: dict[str, list[int]] = {}
    names: dict[str, str] = {}
    for reading in readings:
        for network in reading["networks"]:
            if network.get("signal_dbm") is not None:
                by_bssid.setdefault(network["bssid"], []).append(network["signal_dbm"])
                names[network["bssid"]] = network["ssid"]
    summary = [
        {
            "ssid": names[bssid],
            "bssid": bssid,
            "samples": len(values),
            "average_dbm": round(mean(values), 1),
            "best_dbm": max(values),
            "worst_dbm": min(values),
        }
        for bssid, values in by_bssid.items()
    ]
    return {"readings": readings, "summary": sorted(summary, key=lambda x: x["average_dbm"], reverse=True)}


def generate_password(length: int = 20) -> str:
    length = max(16, min(length, 64))
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in password)
            and any(c.isupper() for c in password)
            and any(c.isdigit() for c in password)
            and any(c in "!@#$%^&*()-_=+" for c in password)
        ):
            return password


def _qr_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace(":", "\\:")


def wifi_qr_payload(ssid: str, password: str, security: str = "WPA") -> str:
    security = security.upper()
    if security not in {"WPA", "WEP", "NOPASS"}:
        security = "WPA"
    if security == "NOPASS":
        return f"WIFI:T:nopass;S:{_qr_escape(ssid)};;"
    return f"WIFI:T:{security};S:{_qr_escape(ssid)};P:{_qr_escape(password)};;"



def current_connected_wifi_for_qr(info: dict[str, Any] | None = None,
                                  networks: list[WifiNetwork] | None = None) -> dict[str, Any]:
    """Detect the currently connected WiFi for QR creation.

    Returns SSID/BSSID/security where the OS exposes them. The saved WiFi
    password is never retrieved; Android does not expose it to Termux, so the
    caller must ask the owner to type it once in a hidden prompt.
    """
    data = info if info is not None else current_wifi_info()
    ssid = str(data.get("ssid") or data.get("SSID") or "").strip().strip('"')
    bssid = str(data.get("bssid") or data.get("BSSID") or "").strip().lower()
    security = str(data.get("security") or data.get("capabilities") or "").upper()
    raw = str(data.get("active_connection_raw") or "")
    if raw and not ssid:
        parts = raw.split(":")
        # nmcli terse: ACTIVE:SSID:BSSID(6 parts):CHAN:SIGNAL:SECURITY
        if len(parts) >= 11:
            ssid = parts[1]
            bssid = ":".join(parts[2:8]).lower()
            security = parts[-1].upper()
    if ssid in {"<unknown ssid>", "unknown", "0x"}:
        ssid = ""
    scanned = networks
    if scanned is None and (ssid or bssid):
        scanned, _ = scan_wifi()
    for net in scanned or []:
        if (bssid and net.bssid.lower() == bssid) or (ssid and net.ssid == ssid):
            ssid = net.ssid or ssid
            bssid = net.bssid or bssid
            security = (net.security or security).upper()
            break
    if not ssid:
        return {"connected": False, "ssid": None, "bssid": bssid or None,
                "security": None, "error": "No currently connected WiFi was detected."}
    qr_security = "NOPASS" if security in {"", "OPEN", "--", "NONE"} else ("WEP" if "WEP" in security and "WPA" not in security else "WPA")
    return {"connected": True, "ssid": ssid, "bssid": bssid or None,
            "security": qr_security, "detected_security": security or None}


def create_wifi_qr(ssid: str, password: str, security: str = "WPA") -> dict[str, Any]:
    payload = wifi_qr_payload(ssid, password, security)
    result: dict[str, Any] = {"ssid": ssid, "security": security.upper(), "image_path": None}
    try:
        import qrcode  # type: ignore
    except ImportError:
        result["payload"] = payload
        result["note"] = "qrcode package is not installed. The payload above contains the password; do not share it."
        return result
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORTS_DIR / "my_wifi_qr.png"
    qrcode.make(payload).save(path)
    result["image_path"] = str(path)
    result["note"] = "QR image contains your WiFi password. Share it only with trusted guests."
    return result


def speed_ping_dns_test(download_bytes: int = 1_000_000) -> dict[str, Any]:
    gateway = gateway_detection().get("address")
    result: dict[str, Any] = {
        "gateway": gateway,
        "gateway_ping": ping_host(gateway) if gateway else {"success": False, "error": "Gateway not detected"},
        "dns_lookup": dns_lookup(),
        "internet_tcp_443": tcp_connect("1.1.1.1", 443),
        "download_test": None,
    }
    # Cloudflare's public speed endpoint; only runs when the user selects it.
    url = f"https://speed.cloudflare.com/__down?bytes={download_bytes}"
    started = time.monotonic()
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "WiFi-Security-Toolkit/1.1"})
        with urllib.request.urlopen(request, timeout=20) as response:
            data = response.read(download_bytes + 1)
        elapsed = max(time.monotonic() - started, 0.001)
        result["download_test"] = {
            "success": True,
            "bytes": len(data),
            "seconds": round(elapsed, 3),
            "mbps": round((len(data) * 8) / elapsed / 1_000_000, 2),
            "note": "Approximate download speed; uses about 1 MB of data.",
        }
    except Exception as exc:  # urllib raises several exception types
        result["download_test"] = {"success": False, "error": str(exc)}
    return result


def display_dict(data: dict[str, Any]) -> None:
    print_key_values(data)
