"""English interface labels for the terminal UI."""

from __future__ import annotations

TEXT = {
    "main_menu": "Main Menu",
    "scanner": "WiFi Scanner",
    "network": "Network Analyzer",
    "audit": "WiFi Security Audit",
    "devices": "Connected Devices",
    "router": "Router Security Checker",
    "password": "Password Strength Checker",
    "diagnostics": "Network Diagnostics",
    "report": "Generate Security Report",
    "system": "System Information",
    "selected": "Select WiFi / Detailed Audit",
    "signal": "Signal History",
    "channel": "Channel Recommendation",
    "generator": "Strong Password Generator",
    "qr": "My WiFi QR Code",
    "speed": "Speed / Ping / DNS Test",
    "history": "Scan History / New Device Check",
    "topology": "Network Topology",
    "inventory": "Device Inventory",
    "firewall": "Firewall Audit",
    "dns_security": "DNS Security Checker",
    "tls": "SSL/TLS Certificate Checker",
    "cve": "CVE / Vulnerability Lookup",
    "monitor": "Live Network Monitor",
    "backup": "Backup / Restore",
    "dependencies": "Dependency Checker",
    "credential_audit": "WiFi Credential Security Auditor",
    "exit": "Exit",
    "select": "Select an option",
    "authorized": "Authorized use only: assess networks you own or have explicit permission to test.",
    "no_attack": "No password cracking, deauthentication, handshake capture, or packet injection.",
}


def t(key: str) -> str:
    """Return the English label for *key* (falls back to the key itself)."""
    return TEXT.get(key, key)
