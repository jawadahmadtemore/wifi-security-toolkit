"""Network/WiFi intelligence: topology, IPv6, DNS, and adapter details."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any, Optional

from .advanced import enrich_devices
from .common import command_exists, is_termux, run_command
from .core import validate_hostname
from .network_analyzer import (
    current_wifi_info,
    dns_servers,
    gateway_detection,
    interfaces,
    local_ip_addresses,
    network_information,
    primary_local_ip,
)
from .wifi_scanner import scan_wifi


def ipv6_analysis() -> dict[str, Any]:
    addresses: list[dict[str, Any]] = []
    for interface in interfaces():
        for address in interface.get("addresses", []):
            value = str(address.get("address") or "")
            try:
                parsed = ipaddress.ip_address(value)
            except ValueError:
                continue
            if parsed.version == 6:
                addresses.append(
                    {
                        "interface": interface.get("name"),
                        "address": value,
                        "prefix_length": address.get("prefix_length"),
                        "scope": address.get("scope"),
                        "link_local": parsed.is_link_local,
                        "private": parsed.is_private,
                        "global": parsed.is_global,
                        "loopback": parsed.is_loopback,
                    }
                )
    return {
        "ipv6_addresses": addresses,
        "ipv6_available": any(not item["loopback"] for item in addresses),
        "note": "Link-local IPv6 alone does not prove internet IPv6 connectivity.",
    }


def dns_analyzer(hostname: str = "example.com") -> dict[str, Any]:
    hostname = validate_hostname(hostname)
    records: dict[str, list[str]] = {"A": [], "AAAA": []}
    errors: list[str] = []
    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(hostname, None):
            value = sockaddr[0]
            key = "A" if family == socket.AF_INET else "AAAA" if family == socket.AF_INET6 else None
            if key and value not in records[key]:
                records[key].append(value)
    except OSError as exc:
        errors.append(str(exc))

    tool_records: dict[str, list[str]] = {}
    if command_exists("dig"):
        for record_type in ("A", "AAAA", "MX", "TXT", "NS"):
            result = run_command(["dig", "+short", hostname, record_type], timeout=10)
            if result.ok:
                tool_records[record_type] = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    elif command_exists("nslookup"):
        result = run_command(["nslookup", hostname], timeout=10)
        tool_records["nslookup"] = (result.stdout or result.stderr).strip().splitlines()[-10:]

    return {
        "hostname": hostname,
        "configured_dns_servers": dns_servers(),
        "records": records,
        "tool_records": tool_records,
        "errors": errors,
        "dns_over_https_note": "This check does not prove whether apps/browser use encrypted DNS.",
    }


def wireless_adapter_info() -> dict[str, Any]:
    if is_termux():
        return {
            "supported": False,
            "message": "[NOT SUPPORTED ON THIS PLATFORM] Android/Termux does not expose full wireless adapter/driver details.",
            "current_wifi": current_wifi_info(),
            "alternative": "Use WiFi Scanner and Network Analyzer; Termux:API exposes current SSID/BSSID/RSSI/frequency where permitted.",
        }

    adapters: list[dict[str, Any]] = []
    if command_exists("iw"):
        result = run_command(["iw", "dev"], timeout=10)
        current: Optional[dict[str, Any]] = None
        for line in result.stdout.splitlines():
            interface = re.match(r"\s*Interface\s+(\S+)", line)
            if interface:
                current = {"interface": interface.group(1)}
                adapters.append(current)
                continue
            if current is not None:
                for key in ("ifindex", "wdev", "addr", "ssid", "type", "channel", "txpower"):
                    match = re.match(rf"\s*{key}\s+(.+)", line)
                    if match:
                        current[key] = match.group(1).strip()
        phy = run_command(["iw", "list"], timeout=10)
        capabilities = []
        for capability in ("monitor", "AP", "managed", "P2P-client", "P2P-GO"):
            if capability.lower() in phy.stdout.lower():
                capabilities.append(capability)
        return {"supported": True, "source": "iw", "adapters": adapters, "advertised_modes": capabilities}

    if command_exists("nmcli"):
        result = run_command(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "dev", "status"], timeout=10)
        for line in result.stdout.splitlines():
            parts = line.split(":")
            if len(parts) >= 4 and parts[1] == "wifi":
                adapters.append({"interface": parts[0], "type": parts[1], "state": parts[2], "connection": parts[3]})
        return {"supported": bool(adapters), "source": "nmcli", "adapters": adapters}

    return {
        "supported": False,
        "message": "[NOT SUPPORTED ON THIS PLATFORM] No iw/nmcli wireless adapter tool was found.",
        "alternative": "Run bash install.sh on Kali/Ubuntu/Debian.",
    }


def network_topology(devices: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
    gateway = gateway_detection()
    local_ip = primary_local_ip()
    networks, messages = scan_wifi()
    enriched = enrich_devices(devices or [])
    lines = [
        "Internet / upstream network",
        "        |",
        f"Gateway/Router: {gateway.get('address') or 'not detected'} ({gateway.get('confidence')})",
        "        |",
        f"This device: {local_ip or 'not detected'}",
    ]
    if enriched:
        lines.append("        +-- Connected devices:")
        for device in enriched:
            lines.append(
                f"            - {device.get('ip')}  {device.get('mac')}  "
                f"{device.get('hostname')}  [{device.get('role')}]"
            )
    else:
        lines.append("        +-- Connected devices: run authorized device discovery to populate")
    if networks:
        lines.append("Visible WiFi access points:")
        for network in networks:
            lines.append(
                f"  - {network.ssid} ({network.bssid}) channel {network.channel} "
                f"signal {network.signal_percent}% security {network.security}"
            )
    return {
        "gateway": gateway,
        "local_ip_addresses": local_ip_addresses(),
        "primary_local_ip": local_ip,
        "ipv6": ipv6_analysis(),
        "dns_servers": dns_servers(),
        "current_wifi": current_wifi_info(),
        "visible_networks": [network.to_dict() for network in networks],
        "scan_messages": messages,
        "devices": enriched,
        "topology_text": "\n".join(lines),
    }


def enterprise_network_summary() -> dict[str, Any]:
    return {
        "network": network_information(),
        "ipv6": ipv6_analysis(),
        "dns": dns_analyzer(),
        "wireless_adapter": wireless_adapter_info(),
    }
