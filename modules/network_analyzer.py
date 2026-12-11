"""Local network information and safe diagnostics."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
from pathlib import Path
from typing import Any, Optional

from .common import Colors, command_exists, is_termux, print_key_values, run_command


def local_ip_addresses() -> list[str]:
    addresses: set[str] = set()
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addresses.add(item[4][0])
    except OSError:
        pass

    # UDP connect does not send application data; it asks the OS which source
    # address would be used for the default route.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.connect(("8.8.8.8", 53))
            addresses.add(sock.getsockname()[0])
    except OSError:
        pass
    return sorted(address for address in addresses if not address.startswith("127."))


def primary_local_ip() -> Optional[str]:
    addresses = local_ip_addresses()
    private = [address for address in addresses if ipaddress.ip_address(address).is_private]
    return (private or addresses or [None])[0]


def parse_gateway_from_route(text: str) -> Optional[str]:
    """Extract a gateway from common ``ip route`` output formats."""
    patterns = [
        r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)",
        r"\bvia\s+(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+",
    ]
    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            return match.group(1)
    return None


def _valid_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def _arp_ips() -> set[str]:
    result: set[str] = set()
    try:
        for line in Path("/proc/net/arp").read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 4 and fields[3] != "00:00:00:00:00:00":
                result.add(fields[0])
    except OSError:
        pass
    if command_exists("ip"):
        neigh = run_command(["ip", "neigh", "show"], timeout=5)
        for line in neigh.stdout.splitlines():
            match = re.match(r"(\d+\.\d+\.\d+\.\d+)\s", line)
            if match and "lladdr" in line:
                result.add(match.group(1))
    return result


def _tcp_reachable(host: str, ports: tuple[int, ...] = (53, 80, 443)) -> bool:
    for port in ports:
        try:
            with socket.create_connection((host, port), timeout=0.7):
                return True
        except OSError:
            continue
    return False


def gateway_detection() -> dict[str, Any]:
    """Detect the gateway, with a clearly labelled Termux fallback.

    Android often hides the default route from Termux. In that case common
    private-subnet gateway candidates (.1 and .254) are checked against the
    ARP table and common router TCP ports. A fallback result is reported as
    inferred, never as an OS-confirmed route.
    """
    if command_exists("ip"):
        commands = [
            ["ip", "route", "show", "default"],
            ["ip", "route", "get", "1.1.1.1"],
            ["ip", "route", "show", "table", "all"],
        ]
        for command in commands:
            result = run_command(command, timeout=10)
            gateway = parse_gateway_from_route(result.stdout)
            if gateway:
                return {"address": gateway, "method": " ".join(command), "confidence": "confirmed"}

    route_file = Path("/proc/net/route")
    try:
        for line in route_file.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 3 and fields[1] == "00000000" and fields[2] != "00000000":
                raw = bytes.fromhex(fields[2])
                return {
                    "address": socket.inet_ntoa(raw[::-1]),
                    "method": "/proc/net/route",
                    "confidence": "confirmed",
                }
    except (OSError, ValueError):
        pass

    if command_exists("route"):
        result = run_command(["route", "-n"], timeout=10)
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "0.0.0.0" and _valid_ipv4(fields[1]):
                return {"address": fields[1], "method": "route -n", "confidence": "confirmed"}

    if is_termux() and command_exists("getprop"):
        for prop in ("dhcp.wlan0.gateway", "net.gateway", "dhcp.eth0.gateway"):
            result = run_command(["getprop", prop], timeout=5)
            value = result.stdout.strip()
            if _valid_ipv4(value):
                return {"address": value, "method": f"getprop {prop}", "confidence": "confirmed"}

    local_ip = primary_local_ip()
    if local_ip and ipaddress.ip_address(local_ip).is_private:
        prefix = ".".join(local_ip.split(".")[:3])
        candidates = [f"{prefix}.1", f"{prefix}.254"]
        arp_ips = _arp_ips()
        for candidate in candidates:
            if candidate in arp_ips or _tcp_reachable(candidate):
                return {
                    "address": candidate,
                    "method": "private-subnet candidate verified by ARP/TCP response",
                    "confidence": "inferred",
                }
        return {
            "address": None,
            "method": "Android hid the default route; common candidates did not respond",
            "confidence": "unknown",
            "candidates_checked": candidates,
        }

    return {"address": None, "method": "not detected", "confidence": "unknown"}


def gateway_address() -> Optional[str]:
    return gateway_detection().get("address")


def dns_servers() -> list[str]:
    servers: list[str] = []
    try:
        for line in Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver" and parts[1] not in servers:
                servers.append(parts[1])
    except OSError:
        pass

    if command_exists("resolvectl"):
        result = run_command(["resolvectl", "dns"], timeout=10)
        for address in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", result.stdout):
            if address not in servers:
                servers.append(address)

    if is_termux() and command_exists("getprop"):
        for prop in (
            "net.dns1",
            "net.dns2",
            "dhcp.wlan0.dns1",
            "dhcp.wlan0.dns2",
            "dhcp.eth0.dns1",
            "dhcp.eth0.dns2",
        ):
            result = run_command(["getprop", prop], timeout=5)
            value = result.stdout.strip()
            if _valid_ipv4(value) and value not in servers:
                servers.append(value)
    return servers


def interfaces() -> list[dict[str, Any]]:
    result_data: list[dict[str, Any]] = []
    if command_exists("ip"):
        result = run_command(["ip", "-j", "addr", "show"], timeout=10)
        if result.ok:
            try:
                for item in json.loads(result.stdout):
                    addresses = []
                    for addr in item.get("addr_info", []):
                        if addr.get("local"):
                            addresses.append(
                                {
                                    "address": addr.get("local"),
                                    "prefix_length": addr.get("prefixlen"),
                                    "family": addr.get("family"),
                                    "scope": addr.get("scope"),
                                }
                            )
                    result_data.append(
                        {
                            "name": item.get("ifname"),
                            "state": item.get("operstate"),
                            "mac": item.get("address"),
                            "mtu": item.get("mtu"),
                            "addresses": addresses,
                        }
                    )
                return result_data
            except (json.JSONDecodeError, TypeError, ValueError):
                pass

        result = run_command(["ip", "addr", "show"], timeout=10)
        current: Optional[dict[str, Any]] = None
        for line in result.stdout.splitlines():
            header = re.match(r"\d+:\s+([^:@]+)(?:@[^:]+)?:\s+<([^>]*)>.*state\s+(\S+)", line)
            if header:
                current = {"name": header.group(1), "state": header.group(3), "addresses": []}
                result_data.append(current)
                continue
            inet = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line)
            if inet and current is not None:
                current["addresses"].append(
                    {"address": inet.group(1), "prefix_length": int(inet.group(2)), "family": "inet"}
                )
        if result_data:
            return result_data

    if command_exists("ifconfig"):
        result = run_command(["ifconfig"], timeout=10)
        current = None
        for line in result.stdout.splitlines():
            header = re.match(r"^([A-Za-z0-9_.:-]+):?\s", line)
            if header and not line.startswith((" ", "\t")):
                current = {"name": header.group(1).rstrip(":"), "state": "unknown", "addresses": []}
                result_data.append(current)
            inet = re.search(r"inet\s+(?:addr:)?(\d+\.\d+\.\d+\.\d+)", line)
            if inet and current is not None:
                current["addresses"].append({"address": inet.group(1), "family": "inet"})
    return result_data


def current_wifi_info() -> dict[str, Any]:
    """Return current connection details where the OS exposes them."""
    if is_termux() and command_exists("termux-wifi-connectioninfo"):
        result = run_command(["termux-wifi-connectioninfo"], timeout=15)
        if result.ok:
            try:
                data = json.loads(result.stdout)
                if isinstance(data, dict):
                    return data
            except json.JSONDecodeError:
                pass
        return {"error": (result.stderr or result.stdout).strip() or "No connection information returned"}

    if command_exists("nmcli"):
        result = run_command(
            ["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,CHAN,SIGNAL,SECURITY", "dev", "wifi"],
            timeout=15,
        )
        for line in result.stdout.splitlines():
            # BSSID contains escaped colons in terse mode.
            if line.startswith("yes:"):
                return {"active_connection_raw": line.replace("\\:", ":")}
    return {"status": "Current WiFi details are not exposed by an available tool"}


def network_information() -> dict[str, Any]:
    gateway = gateway_detection()
    dns = dns_servers()
    return {
        "hostname": socket.gethostname(),
        "local_ip_addresses": local_ip_addresses(),
        "primary_local_ip": primary_local_ip(),
        "gateway": gateway.get("address"),
        "gateway_detection": gateway,
        "dns_servers": dns,
        "dns_note": (
            None
            if dns
            else "Android/Termux did not expose DNS server addresses; DNS lookup is tested in Diagnostics."
        ),
        "interfaces": interfaces(),
        "current_wifi": current_wifi_info(),
    }


def ping_host(host: str, count: int = 3, timeout: int = 8) -> dict[str, Any]:
    if not command_exists("ping"):
        return {"host": host, "success": False, "error": "ping command is not installed"}
    result = run_command(["ping", "-c", str(count), "-W", "2", host], timeout=timeout)
    loss_match = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", result.stdout)
    avg_match = re.search(r"=\s*[\d.]+/([\d.]+)/", result.stdout)
    return {
        "host": host,
        "success": result.ok,
        "packet_loss_percent": float(loss_match.group(1)) if loss_match else None,
        "average_ms": float(avg_match.group(1)) if avg_match else None,
        "details": (result.stdout or result.stderr).strip().splitlines()[-2:],
    }


def tcp_connect(host: str, port: int, timeout: float = 3.0) -> dict[str, Any]:
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {
                "host": host,
                "port": port,
                "open": True,
                "response_ms": round((time.monotonic() - started) * 1000, 2),
            }
    except OSError as exc:
        return {"host": host, "port": port, "open": False, "error": str(exc)}


def dns_lookup(hostname: str = "example.com") -> dict[str, Any]:
    started = time.monotonic()
    try:
        results = socket.getaddrinfo(hostname, 443, proto=socket.IPPROTO_TCP)
        addresses = sorted({item[4][0] for item in results})
        return {
            "hostname": hostname,
            "success": bool(addresses),
            "addresses": addresses,
            "response_ms": round((time.monotonic() - started) * 1000, 2),
        }
    except OSError as exc:
        return {"hostname": hostname, "success": False, "error": str(exc)}


def run_diagnostics() -> dict[str, Any]:
    gateway = gateway_address()
    dns = dns_servers()
    diagnostics: dict[str, Any] = {
        "gateway": gateway,
        "gateway_ping": ping_host(gateway) if gateway else {"success": False, "error": "Gateway not detected"},
        "dns_servers": dns,
        "dns_lookup": dns_lookup(),
        "internet_tcp_443": tcp_connect("1.1.1.1", 443),
    }
    if dns:
        diagnostics["dns_server_tcp_53"] = tcp_connect(dns[0], 53)
    return diagnostics


def display_network_information() -> dict[str, Any]:
    info = network_information()
    print_key_values(
        {
            "hostname": info["hostname"],
            "local_ip_addresses": info["local_ip_addresses"],
            "primary_local_ip": info["primary_local_ip"],
            "gateway": info["gateway"],
            "gateway_confidence": info["gateway_detection"].get("confidence"),
            "gateway_method": info["gateway_detection"].get("method"),
            "dns_servers": info["dns_servers"],
            "dns_note": info["dns_note"],
        }
    )
    print(f"\n{Colors.BOLD}Interfaces:{Colors.RESET}")
    visible_interfaces = [
        interface
        for interface in info["interfaces"]
        if str(interface.get("state", "")).upper() == "UP"
        or any(
            addr.get("address") and not str(addr.get("address")).startswith("127.")
            for addr in interface.get("addresses", [])
        )
    ]
    if not visible_interfaces:
        print("  No active interface details are available. Install iproute2 with bash install.sh.")
    for interface in visible_interfaces:
        addresses = ", ".join(
            f"{addr.get('address')}/{addr.get('prefix_length')}" if addr.get("prefix_length") else str(addr.get("address"))
            for addr in interface.get("addresses", [])
        ) or "no IP address"
        print(f"  - {interface.get('name')}: {interface.get('state')} | {addresses}")
    hidden_count = len(info["interfaces"]) - len(visible_interfaces)
    if hidden_count:
        print(f"  ({hidden_count} inactive Android/system interfaces hidden)")
    print(f"\n{Colors.BOLD}Current WiFi:{Colors.RESET}")
    print_key_values(info["current_wifi"], indent="  ")
    return info


def display_diagnostics() -> dict[str, Any]:
    diagnostics = run_diagnostics()
    print_key_values(diagnostics)
    return diagnostics
