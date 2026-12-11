"""Discover devices on the user's own private local network.

Discovery is intentionally limited to a private IPv4 subnet of at most 254
hosts. It uses ICMP ping when available and reads the local ARP/neighbor
table. It does not exploit services or bypass authentication.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import re
import socket
from pathlib import Path
from typing import Any, Optional

from .common import Colors, command_exists, run_command
from .network_analyzer import gateway_address, interfaces, primary_local_ip


def detect_private_subnet() -> Optional[ipaddress.IPv4Network]:
    local_ip = primary_local_ip()
    if not local_ip:
        return None

    for interface in interfaces():
        for address in interface.get("addresses", []):
            if address.get("address") == local_ip and address.get("prefix_length"):
                try:
                    network = ipaddress.ip_network(
                        f"{local_ip}/{address['prefix_length']}", strict=False
                    )
                except ValueError:
                    continue
                if isinstance(network, ipaddress.IPv4Network) and network.is_private:
                    # Keep scans bounded and predictable on home networks.
                    if network.num_addresses > 256:
                        network = ipaddress.ip_network(f"{local_ip}/24", strict=False)
                    return network

    address = ipaddress.ip_address(local_ip)
    if address.is_private and isinstance(address, ipaddress.IPv4Address):
        return ipaddress.ip_network(f"{local_ip}/24", strict=False)
    return None


def arp_table() -> dict[str, str]:
    table: dict[str, str] = {}

    if command_exists("ip"):
        result = run_command(["ip", "neigh", "show"], timeout=10)
        for line in result.stdout.splitlines():
            ip_match = re.match(r"(\d+\.\d+\.\d+\.\d+)\s", line)
            mac_match = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", line)
            if ip_match and mac_match:
                table[ip_match.group(1)] = mac_match.group(1).lower()

    try:
        lines = Path("/proc/net/arp").read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
        for line in lines:
            fields = line.split()
            if len(fields) >= 4 and re.fullmatch(r"[0-9a-fA-F:]{17}", fields[3]):
                if fields[3] != "00:00:00:00:00:00":
                    table[fields[0]] = fields[3].lower()
    except OSError:
        pass

    if command_exists("arp"):
        result = run_command(["arp", "-a"], timeout=10)
        for ip_address, mac in re.findall(
            r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]{17})", result.stdout
        ):
            table[ip_address] = mac.lower()
    return table


def _ping(ip_address: str) -> bool:
    if not command_exists("ping"):
        return False
    result = run_command(["ping", "-c", "1", "-W", "1", ip_address], timeout=3)
    return result.ok


def _reverse_dns(ip_address: str) -> Optional[str]:
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(1.0)
        return socket.gethostbyaddr(ip_address)[0]
    except OSError:
        return None
    finally:
        socket.setdefaulttimeout(old_timeout)


def discover_devices(max_workers: int = 32) -> tuple[list[dict[str, Any]], list[str]]:
    messages: list[str] = []
    subnet = detect_private_subnet()
    if subnet is None:
        return [], [
            "No private local IPv4 subnet was detected. Connect to your own WiFi/LAN and retry."
        ]

    hosts = [str(host) for host in subnet.hosts()]
    if len(hosts) > 254:
        hosts = hosts[:254]
        messages.append("Scan was limited to the first 254 hosts for safety and speed.")

    if not command_exists("ping"):
        messages.append("ping is not installed; only the existing ARP/neighbor table will be shown.")

    reachable: set[str] = set()
    if command_exists("ping"):
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(_ping, host): host for host in hosts}
            for future in concurrent.futures.as_completed(futures):
                host = futures[future]
                try:
                    if future.result():
                        reachable.add(host)
                except Exception:
                    continue

    arp = arp_table()
    local_ip = primary_local_ip()
    gateway = gateway_address()
    candidate_ips = reachable | {ip for ip in arp if ipaddress.ip_address(ip) in subnet}
    if local_ip:
        candidate_ips.add(local_ip)
    if gateway:
        candidate_ips.add(gateway)

    devices: list[dict[str, Any]] = []
    for ip_address in sorted(candidate_ips, key=lambda value: ipaddress.ip_address(value)):
        role = "device"
        if ip_address == local_ip:
            role = "this device"
        elif ip_address == gateway:
            role = "gateway/router"
        devices.append(
            {
                "ip": ip_address,
                "mac": arp.get(ip_address, "Unknown"),
                "hostname": _reverse_dns(ip_address) or "Unknown",
                "reachable_by_ping": ip_address in reachable,
                "role": role,
            }
        )

    messages.append(f"Scanned private subnet {subnet} ({len(hosts)} possible hosts).")
    messages.append("Some phones and firewalls block ping, so a device may exist even if it is not listed.")
    return devices, messages


def display_devices(devices: list[dict[str, Any]], messages: list[str]) -> None:
    for message in messages:
        print(f"{Colors.YELLOW}[i] {message}{Colors.RESET}")
    if not devices:
        print(f"{Colors.RED}No devices were discovered.{Colors.RESET}")
        return
    print(f"\n{Colors.BOLD}{'IP Address':<16}{'MAC Address':<19}{'Vendor':<24}{'Hostname':<22}{'Role'}{Colors.RESET}")
    print("-" * 96)
    for device in devices:
        print(
            f"{device['ip']:<16}{str(device['mac'])[:18]:<19}"
            f"{str(device.get('vendor', 'Unknown'))[:23]:<24}"
            f"{str(device['hostname'])[:21]:<22}{device['role']}"
        )
