"""Safe checks for the user's own router/gateway.

Only a small set of common management/service ports is checked with normal TCP
connections. No login attempts, credential guessing, or exploitation is done.
"""

from __future__ import annotations

import http.client
import ssl
from typing import Any, Optional

from .common import Colors, print_key_values
from .network_analyzer import gateway_address, ping_host, tcp_connect


COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP admin/web",
    443: "HTTPS admin/web",
    1900: "UPnP/SSDP (TCP check only)",
    8080: "Alternate HTTP admin",
    8443: "Alternate HTTPS admin",
}


def http_headers(host: str, port: int, use_https: bool) -> dict[str, Any]:
    connection: Optional[http.client.HTTPConnection] = None
    try:
        if use_https:
            context = ssl.create_default_context()
            # Routers often use self-signed certificates. We only read headers
            # from the user's own gateway and send no credentials.
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connection = http.client.HTTPSConnection(host, port, timeout=4, context=context)
        else:
            connection = http.client.HTTPConnection(host, port, timeout=4)
        connection.request("GET", "/", headers={"User-Agent": "WiFi-Security-Toolkit/1.0"})
        response = connection.getresponse()
        headers = {key.lower(): value for key, value in response.getheaders()}
        response.read(2048)
        return {
            "status": response.status,
            "server": headers.get("server", "Not disclosed"),
            "www_authenticate": headers.get("www-authenticate"),
            "strict_transport_security": headers.get("strict-transport-security"),
            "x_frame_options": headers.get("x-frame-options"),
            "content_security_policy": headers.get("content-security-policy"),
        }
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return {"error": str(exc)}
    finally:
        if connection is not None:
            connection.close()


def check_router(
    gateway: Optional[str] = None,
    manual_answers: Optional[dict[str, bool]] = None,
) -> dict[str, Any]:
    gateway = gateway or gateway_address()
    if not gateway:
        return {
            "gateway": None,
            "error": "Gateway/router address could not be detected.",
            "recommendations": ["Connect to your own WiFi/LAN and retry."],
        }

    ports = []
    for port, service in COMMON_PORTS.items():
        result = tcp_connect(gateway, port, timeout=2.0)
        result["service"] = service
        ports.append(result)

    open_ports = {item["port"] for item in ports if item["open"]}
    findings: list[dict[str, str]] = []
    score = 100

    def add(severity: str, title: str, recommendation: str, deduction: int) -> None:
        nonlocal score
        findings.append(
            {"severity": severity, "title": title, "recommendation": recommendation}
        )
        score -= deduction

    if 23 in open_ports:
        add("critical", "Telnet port 23 is open", "Disable Telnet; it sends credentials without encryption.", 30)
    if 21 in open_ports:
        add("high", "FTP port 21 is open", "Disable FTP unless required; use SFTP/SCP instead.", 20)
    if 80 in open_ports or 8080 in open_ports:
        add(
            "medium",
            "Router administration may be available over HTTP",
            "Prefer HTTPS administration and restrict admin access to the local network.",
            10,
        )
    if 1900 in open_ports:
        add("medium", "UPnP-related TCP port 1900 responded", "Disable UPnP if you do not need automatic port forwarding.", 10)
    if 22 in open_ports:
        add("low", "SSH port 22 is open", "Keep SSH LAN-only, use key authentication, and disable password login if possible.", 5)
    if 443 in open_ports or 8443 in open_ports:
        findings.append(
            {
                "severity": "good",
                "title": "HTTPS administration port responded",
                "recommendation": "Use HTTPS for router administration and keep firmware updated.",
            }
        )

    answers = manual_answers or {}
    manual_checks = [
        ("wps_enabled", True, "medium", "WPS is enabled", "Disable WPS PIN mode.", 15),
        ("remote_admin_enabled", True, "high", "Remote administration is enabled", "Disable WAN/remote administration unless absolutely required.", 20),
        ("default_admin_password", True, "critical", "Default administrator password is still used", "Change it immediately to a unique password.", 30),
        ("firmware_updated", False, "medium", "Firmware is not confirmed up to date", "Install the latest official firmware from the router manufacturer.", 15),
        ("wpa3_or_wpa2_aes", False, "high", "WPA3/WPA2-AES is not confirmed", "Enable WPA3-Personal or WPA2-AES only; disable WEP, WPA, and TKIP.", 20),
        ("guest_network_separate", False, "low", "Guest/IoT network is not separated", "Use a separate guest network for visitors and untrusted IoT devices.", 5),
    ]
    for key, risky_value, severity, title, recommendation, deduction in manual_checks:
        if key in answers and answers[key] is risky_value:
            add(severity, title, recommendation, deduction)

    web_headers: dict[str, Any] = {}
    if 443 in open_ports:
        web_headers["https_443"] = http_headers(gateway, 443, True)
    if 80 in open_ports:
        web_headers["http_80"] = http_headers(gateway, 80, False)

    score = max(0, min(100, score))
    return {
        "gateway": gateway,
        "ping": ping_host(gateway),
        "ports": ports,
        "open_ports": sorted(open_ports),
        "web_headers": web_headers,
        "manual_answers": answers,
        "score": score,
        "rating": "Excellent" if score >= 90 else "Good" if score >= 75 else "Needs improvement" if score >= 50 else "Poor",
        "findings": findings,
        "recommendations": [
            "Change default administrator credentials.",
            "Disable WPS, Telnet, FTP, UPnP, and WAN remote administration when unused.",
            "Use WPA3-Personal or WPA2-AES with a passphrase of at least 16 characters.",
            "Update firmware from the official manufacturer source.",
            "Back up router settings after hardening.",
        ],
    }


def display_router_check(result: dict[str, Any]) -> None:
    if result.get("error"):
        print(f"{Colors.RED}{result['error']}{Colors.RESET}")
        return
    print(f"Gateway/router: {Colors.BOLD}{result['gateway']}{Colors.RESET}")
    print(f"Security score: {Colors.BOLD}{result['score']}/100 ({result['rating']}){Colors.RESET}\n")
    print(f"{Colors.BOLD}{'Port':<8}{'Service':<34}{'Status'}{Colors.RESET}")
    print("-" * 54)
    for item in result["ports"]:
        status = f"{Colors.GREEN}OPEN{Colors.RESET}" if item["open"] else "closed/filtered"
        print(f"{item['port']:<8}{item['service']:<34}{status}")

    if result["web_headers"]:
        print(f"\n{Colors.BOLD}Web administration headers:{Colors.RESET}")
        print_key_values(result["web_headers"], indent="  ")

    print(f"\n{Colors.BOLD}Findings:{Colors.RESET}")
    if not result["findings"]:
        print("  No common risky management ports were found. Manual settings still need review.")
    for finding in result["findings"]:
        print(f"  [{finding['severity'].upper()}] {finding['title']}")
        print(f"      {finding['recommendation']}")

    print(f"\n{Colors.BOLD}Recommendations:{Colors.RESET}")
    for recommendation in result["recommendations"]:
        print(f"  - {recommendation}")
