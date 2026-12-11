"""Firewall, DNS security, TLS, configuration, and firmware review."""

from __future__ import annotations

import hashlib
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import quote_plus

from .common import command_exists, is_termux, run_command
from .core import ToolkitError, validate_hostname, validate_port
from .network_analyzer import dns_lookup, dns_servers, gateway_detection
from .network_intelligence import dns_analyzer
from .wifi_scanner import scan_wifi


def firewall_audit() -> dict[str, Any]:
    if is_termux():
        return {
            "supported": False,
            "message": "[NOT SUPPORTED ON THIS PLATFORM] Android/Termux does not expose host firewall configuration.",
            "alternative": "Review Android app permissions, VPN/firewall apps, and router firewall settings manually.",
            "findings": [],
        }

    checks: list[dict[str, Any]] = []
    commands = [
        ("ufw", ["ufw", "status", "verbose"]),
        ("firewalld", ["firewall-cmd", "--state"]),
        ("nftables", ["nft", "list", "ruleset"]),
        ("iptables", ["iptables", "-S"]),
    ]
    for name, command in commands:
        if not command_exists(command[0]):
            checks.append({"tool": name, "available": False, "status": "not installed"})
            continue
        result = run_command(command, timeout=10)
        output = (result.stdout or result.stderr).strip()
        checks.append(
            {
                "tool": name,
                "available": True,
                "command_ok": result.ok,
                "status": output.splitlines()[0] if output else "no output",
                "details": output.splitlines()[:30],
                "permission_note": None if result.ok else "May require sudo/root; no privilege escalation was attempted.",
            }
        )

    active = []
    for check in checks:
        text = " ".join([str(check.get("status", "")), *check.get("details", [])]).lower()
        if "status: active" in text or text.strip() == "running" or "table " in text or "-a input" in text:
            active.append(check["tool"])
    findings = []
    if not active:
        findings.append(
            {
                "severity": "medium",
                "title": "No active host firewall was confirmed",
                "recommendation": "Enable UFW/firewalld/nftables according to your distribution policy, or document why it is managed elsewhere.",
            }
        )
    else:
        findings.append(
            {
                "severity": "good",
                "title": f"Firewall activity detected: {', '.join(active)}",
                "recommendation": "Review rules manually; this audit does not change firewall policy.",
            }
        )
    return {"supported": True, "checks": checks, "active_tools": active, "findings": findings}


def dns_security_check(hostname: str = "example.com") -> dict[str, Any]:
    analysis = dns_analyzer(hostname)
    servers = analysis["configured_dns_servers"]
    findings: list[dict[str, str]] = []
    if not servers:
        findings.append(
            {
                "severity": "low",
                "title": "DNS servers are hidden by the platform",
                "recommendation": "Confirm DNS settings in Android/router settings; successful lookup alone does not identify the resolver.",
            }
        )
    lookup = dns_lookup(hostname)
    if not lookup.get("success"):
        findings.append(
            {
                "severity": "high",
                "title": "DNS lookup failed",
                "recommendation": "Check gateway, DNS server reachability, captive portal, and VPN settings.",
            }
        )
    else:
        findings.append(
            {
                "severity": "good",
                "title": "DNS lookup succeeded",
                "recommendation": "Consider trusted encrypted DNS in the browser/OS/router where supported.",
            }
        )

    dnssec: dict[str, Any] = {"checked": False}
    if command_exists("dig"):
        result = run_command(["dig", "+dnssec", "+short", hostname, "A"], timeout=10)
        dnssec = {
            "checked": result.ok,
            "rrsig_present": "RRSIG" in result.stdout,
            "output": result.stdout.strip().splitlines()[:10],
            "note": "Absence of RRSIG in short output does not by itself prove DNS is insecure.",
        }
    return {
        "hostname": hostname,
        "configured_dns_servers": servers,
        "analysis": analysis,
        "lookup": lookup,
        "dnssec": dnssec,
        "findings": findings,
    }


def parse_certificate(cert: dict[str, Any], hostname: str) -> dict[str, Any]:
    def flatten(name: Any) -> dict[str, str]:
        result: dict[str, str] = {}
        for group in name or []:
            for key, value in group:
                result[str(key)] = str(value)
        return result

    not_after_raw = cert.get("notAfter")
    not_before_raw = cert.get("notBefore")
    expires = None
    days_remaining = None
    if not_after_raw:
        try:
            expires = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_remaining = (expires - datetime.now(timezone.utc)).days
        except ValueError:
            pass
    san = [value for kind, value in cert.get("subjectAltName", []) if kind.lower() == "dns"]
    hostname_matches = hostname.lower() in [item.lower() for item in san] or any(
        item.startswith("*.") and hostname.lower().endswith(item[1:].lower()) for item in san
    )
    findings = []
    if days_remaining is not None and days_remaining < 0:
        findings.append({"severity": "critical", "title": "Certificate is expired", "recommendation": "Renew the certificate immediately."})
    elif days_remaining is not None and days_remaining < 30:
        findings.append({"severity": "medium", "title": "Certificate expires within 30 days", "recommendation": "Renew before expiry and automate renewal."})
    if san and not hostname_matches:
        findings.append({"severity": "high", "title": "Hostname is not listed in SAN", "recommendation": "Use a certificate issued for this hostname."})
    if not findings:
        findings.append({"severity": "good", "title": "Certificate dates/hostname look valid", "recommendation": "Continue monitoring expiry and TLS configuration."})
    return {
        "subject": flatten(cert.get("subject")),
        "issuer": flatten(cert.get("issuer")),
        "serial_number": cert.get("serialNumber"),
        "version": cert.get("version"),
        "not_before": not_before_raw,
        "not_after": not_after_raw,
        "days_remaining": days_remaining,
        "subject_alt_names": san,
        "hostname_matches": hostname_matches,
        "findings": findings,
    }


def tls_certificate_check(hostname: str, port: int = 443, timeout: float = 8.0) -> dict[str, Any]:
    hostname = validate_hostname(hostname)
    port = validate_port(port)
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                der = tls.getpeercert(binary_form=True)
                cipher = tls.cipher()
                version = tls.version()
    except (OSError, ssl.SSLError) as exc:
        raise ToolkitError(f"TLS check failed for {hostname}:{port}: {exc}") from exc

    parsed = parse_certificate(cert, hostname)
    findings = list(parsed.pop("findings"))
    if version in {"TLSv1", "TLSv1.1", "SSLv3"}:
        findings.append(
            {
                "severity": "high",
                "title": f"Legacy TLS version negotiated: {version}",
                "recommendation": "Disable TLS 1.1 and older; prefer TLS 1.2 or TLS 1.3.",
            }
        )
    return {
        "hostname": hostname,
        "port": port,
        "tls_version": version,
        "cipher": {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]} if cipher else None,
        "sha256_fingerprint": hashlib.sha256(der).hexdigest() if der else None,
        "certificate": parsed,
        "findings": findings,
    }


def configuration_audit() -> dict[str, Any]:
    networks, messages = scan_wifi()
    findings: list[dict[str, str]] = []
    for network in networks:
        security = network.security.upper()
        if security == "OPEN" or "WEP" in security:
            findings.append(
                {
                    "severity": "critical",
                    "title": f"{network.ssid}: weak/open encryption ({network.security})",
                    "recommendation": "Use WPA3-Personal or WPA2-AES with a long unique passphrase.",
                }
            )
        if "TKIP" in security:
            findings.append(
                {
                    "severity": "high",
                    "title": f"{network.ssid}: TKIP enabled",
                    "recommendation": "Disable TKIP; use AES/CCMP or WPA3-SAE.",
                }
            )
        if "WPS" in security:
            findings.append(
                {
                    "severity": "medium",
                    "title": f"{network.ssid}: WPS visible",
                    "recommendation": "Disable WPS PIN mode in router settings.",
                }
            )
    if not findings and networks:
        findings.append(
            {
                "severity": "good",
                "title": "No weak visible WiFi encryption was detected",
                "recommendation": "Keep firmware updated and review router administration settings.",
            }
        )
    return {
        "gateway": gateway_detection(),
        "dns_servers": dns_servers(),
        "visible_network_count": len(networks),
        "scan_messages": messages,
        "findings": findings,
    }


def firmware_review(
    vendor: str = "",
    model: str = "",
    current_version: str = "",
    latest_version: str = "",
) -> dict[str, Any]:
    vendor = vendor.strip()
    model = model.strip()
    current_version = current_version.strip()
    latest_version = latest_version.strip()
    query = quote_plus(" ".join(part for part in (vendor, model, "firmware security advisory") if part))
    findings = []
    if current_version and latest_version and current_version != latest_version:
        findings.append(
            {
                "severity": "medium",
                "title": "Installed firmware differs from the latest version supplied",
                "recommendation": "Read the official release notes and update from the manufacturer source after backing up settings.",
            }
        )
    elif current_version and latest_version:
        findings.append(
            {
                "severity": "good",
                "title": "Installed firmware matches the latest version supplied",
                "recommendation": "Continue checking official advisories periodically.",
            }
        )
    else:
        findings.append(
            {
                "severity": "low",
                "title": "Firmware version was not fully supplied",
                "recommendation": "Check the router admin page and manufacturer support page; do not infer vulnerability from a banner or open port.",
            }
        )
    return {
        "vendor": vendor or None,
        "model": model or None,
        "current_version": current_version or None,
        "latest_version_supplied": latest_version or None,
        "official_advisory_search": f"https://www.google.com/search?q={query}" if query else None,
        "cve_lookup_hint": "Use --cve with the exact vendor/model/version only after confirming them in the router admin page.",
        "findings": findings,
        "warning": "Never claim a vulnerability exists based only on an open port or unverified service banner.",
    }
