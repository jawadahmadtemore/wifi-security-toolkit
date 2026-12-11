"""Defensive analysis of visible WiFi security configurations."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from .common import Colors
from .wifi_scanner import WifiNetwork


def audit_network(network: WifiNetwork) -> dict[str, Any]:
    security = network.security.upper()
    findings: list[dict[str, str]] = []
    score = 100

    def add(severity: str, title: str, recommendation: str, deduction: int) -> None:
        nonlocal score
        findings.append(
            {"severity": severity, "title": title, "recommendation": recommendation}
        )
        score -= deduction

    if security == "OPEN":
        add(
            "critical",
            "Open network with no WiFi encryption",
            "Use WPA3-Personal, or WPA2/WPA3 transition mode only when older devices require it.",
            70,
        )
    if "WEP" in security:
        add(
            "critical",
            "WEP encryption is obsolete and unsafe",
            "Replace WEP with WPA3-Personal or WPA2-AES with a long unique passphrase.",
            65,
        )
    if "WPA" in security and "WPA2" not in security and "WPA3" not in security:
        add(
            "high",
            "Legacy WPA-only security",
            "Upgrade the access point to WPA3 or WPA2-AES.",
            35,
        )
    if "TKIP" in security:
        add(
            "high",
            "TKIP cipher is enabled",
            "Disable TKIP and use AES/CCMP or WPA3-SAE only.",
            25,
        )
    if "WPS" in security:
        add(
            "medium",
            "WPS appears to be enabled",
            "Disable WPS PIN mode in the router settings.",
            15,
        )
    if network.ssid == "<hidden>":
        add(
            "low",
            "SSID is hidden",
            "Hiding an SSID is not a security control; rely on WPA3/WPA2 and a strong passphrase.",
            3,
        )
    if network.signal_percent is not None and network.signal_percent < 25:
        add(
            "low",
            "Very weak signal",
            "Move the access point, reduce obstructions, or add a properly configured access point.",
            3,
        )

    if "WPA3" in security and not findings:
        findings.append(
            {
                "severity": "good",
                "title": "WPA3 is enabled",
                "recommendation": "Keep router firmware updated and use a long unique passphrase.",
            }
        )
    elif "WPA2" in security and not findings:
        findings.append(
            {
                "severity": "good",
                "title": "WPA2 is enabled",
                "recommendation": "Prefer WPA3 when all important devices support it; keep firmware updated.",
            }
        )

    score = max(0, min(100, score))
    rating = (
        "Excellent" if score >= 90 else
        "Good" if score >= 75 else
        "Needs improvement" if score >= 50 else
        "Poor"
    )
    return {
        "ssid": network.ssid,
        "bssid": network.bssid,
        "security": network.security,
        "score": score,
        "rating": rating,
        "findings": findings,
    }


def audit_networks(networks: list[WifiNetwork]) -> dict[str, Any]:
    audits = [audit_network(network) for network in networks]
    channel_counts = Counter(network.channel for network in networks if network.channel)
    congested_channels = [
        {"channel": channel, "network_count": count}
        for channel, count in sorted(channel_counts.items())
        if count >= 4
    ]

    ssid_security: dict[str, set[str]] = defaultdict(set)
    ssid_bssids: dict[str, set[str]] = defaultdict(set)
    for network in networks:
        if network.ssid != "<hidden>":
            ssid_security[network.ssid].add(network.security)
            ssid_bssids[network.ssid].add(network.bssid)

    duplicate_warnings = []
    for ssid, securities in ssid_security.items():
        if len(ssid_bssids[ssid]) > 1 and len(securities) > 1:
            duplicate_warnings.append(
                {
                    "ssid": ssid,
                    "bssid_count": len(ssid_bssids[ssid]),
                    "security_types": sorted(securities),
                    "warning": "Same SSID uses different security types. Verify this is your authorized access point and not an imitation network.",
                }
            )

    recommendations = [
        "Use WPA3-Personal where supported; otherwise WPA2-AES only.",
        "Use a unique passphrase of at least 16 characters.",
        "Disable WPS PIN, remote administration, Telnet, and unused services.",
        "Change the router administrator password and update firmware regularly.",
        "Use a separate guest network for visitors and untrusted IoT devices.",
        "Choose the least congested 5 GHz or 6 GHz channel available.",
    ]
    return {
        "network_count": len(networks),
        "audits": audits,
        "congested_channels": congested_channels,
        "duplicate_ssid_warnings": duplicate_warnings,
        "recommendations": recommendations,
    }


def display_audit(audit: dict[str, Any]) -> None:
    if not audit["audits"]:
        print(f"{Colors.YELLOW}No networks were available to audit.{Colors.RESET}")
        return

    for item in audit["audits"]:
        color = Colors.GREEN if item["score"] >= 75 else Colors.YELLOW if item["score"] >= 50 else Colors.RED
        print(
            f"\n{Colors.BOLD}{item['ssid']}{Colors.RESET} ({item['bssid']}) — "
            f"{item['security']} — {color}{item['score']}/100 {item['rating']}{Colors.RESET}"
        )
        for finding in item["findings"]:
            print(f"  [{finding['severity'].upper()}] {finding['title']}")
            print(f"      {finding['recommendation']}")

    if audit["congested_channels"]:
        print(f"\n{Colors.BOLD}Congested channels:{Colors.RESET}")
        for item in audit["congested_channels"]:
            print(f"  Channel {item['channel']}: {item['network_count']} visible networks")

    if audit["duplicate_ssid_warnings"]:
        print(f"\n{Colors.YELLOW}{Colors.BOLD}Duplicate SSID warnings:{Colors.RESET}")
        for warning in audit["duplicate_ssid_warnings"]:
            print(f"  {warning['ssid']}: {warning['warning']}")

    print(f"\n{Colors.BOLD}General recommendations:{Colors.RESET}")
    for recommendation in audit["recommendations"]:
        print(f"  - {recommendation}")
