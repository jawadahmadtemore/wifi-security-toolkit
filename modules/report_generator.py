"""Generate Markdown, JSON, HTML, and PDF security reports."""

from __future__ import annotations

import html
import json
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .advanced import channel_recommendation, enrich_devices, save_scan_history
from .common import REPORTS_DIR, detect_platform, dependency_status
from .device_discovery import discover_devices
from .network_analyzer import network_information, run_diagnostics
from .router_checker import check_router
from .security_audit import audit_networks
from .wifi_scanner import scan_wifi


def collect_report_data(
    include_devices: bool = False,
    include_router: bool = True,
) -> dict[str, Any]:
    networks, scan_messages = scan_wifi()
    data: dict[str, Any] = {
        "title": "WiFi Security Toolkit Report",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "authorized_use_notice": (
            "This report is for networks you own or have explicit permission to assess. "
            "No passwords or credentials are included."
        ),
        "system": detect_platform(),
        "dependencies": dependency_status(
            [
                "python3", "ping", "ip", "nmcli", "iw", "iwlist",
                "termux-wifi-scaninfo", "termux-wifi-connectioninfo",
            ]
        ),
        "network": network_information(),
        "wifi_scan": {
            "messages": scan_messages,
            "networks": [network.to_dict() for network in networks],
        },
        "wifi_security_audit": audit_networks(networks),
        "channel_recommendation": channel_recommendation(networks),
        "scan_history": save_scan_history(networks),
        "diagnostics": run_diagnostics(),
    }
    if include_router:
        data["router_check"] = check_router()
    if include_devices:
        devices, messages = discover_devices()
        data["connected_devices"] = {"messages": messages, "devices": enrich_devices(devices)}
    return data


def _markdown_value(value: Any) -> str:
    if value is None:
        return "Not available"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value) if value else "None"
    return str(value).replace("|", "\\|")


def render_markdown(data: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# WiFi Security Toolkit Report")
    lines.append("")
    lines.append(f"- Generated (UTC): `{data['generated_at_utc']}`")
    lines.append(f"- Notice: {data['authorized_use_notice']}")
    lines.append("")

    lines.append("## System")
    for key, value in data["system"].items():
        lines.append(f"- **{key.replace('_', ' ').title()}:** {_markdown_value(value)}")
    lines.append("")

    lines.append("## Dependencies")
    for name, available in data["dependencies"].items():
        lines.append(f"- `{name}`: {'available' if available else 'not available'}")
    lines.append("")

    network = data["network"]
    lines.append("## Network")
    lines.append(f"- Hostname: `{_markdown_value(network.get('hostname'))}`")
    lines.append(f"- Local IP addresses: `{_markdown_value(network.get('local_ip_addresses'))}`")
    lines.append(f"- Gateway: `{_markdown_value(network.get('gateway'))}`")
    lines.append(f"- DNS servers: `{_markdown_value(network.get('dns_servers'))}`")
    lines.append("")
    lines.append("### Interfaces")
    if network.get("interfaces"):
        for interface in network["interfaces"]:
            addresses = ", ".join(
                str(address.get("address")) for address in interface.get("addresses", [])
            ) or "no IP address"
            lines.append(f"- `{interface.get('name')}` — {interface.get('state')} — {addresses}")
    else:
        lines.append("- Interface details were not available.")
    lines.append("")

    lines.append("## WiFi Networks")
    for message in data["wifi_scan"].get("messages", []):
        lines.append(f"> {message}")
    networks = data["wifi_scan"].get("networks", [])
    if networks:
        lines.append("")
        lines.append("| SSID | BSSID | Channel | Signal | Security |")
        lines.append("|---|---|---:|---|---|")
        for item in networks:
            signal = item.get("signal_percent")
            signal_text = f"{signal}%" if signal is not None else "Unknown"
            if item.get("signal_dbm") is not None:
                signal_text += f" ({item['signal_dbm']} dBm)"
            lines.append(
                f"| {_markdown_value(item.get('ssid'))} | `{_markdown_value(item.get('bssid'))}` | "
                f"{_markdown_value(item.get('channel'))} | {signal_text} | {_markdown_value(item.get('security'))} |"
            )
    else:
        lines.append("\nNo WiFi networks could be scanned on this device or with current permissions.")
    lines.append("")

    lines.append("## WiFi Security Audit")
    audits = data["wifi_security_audit"].get("audits", [])
    if audits:
        for audit in audits:
            lines.append(
                f"### {audit['ssid']} — {audit['score']}/100 ({audit['rating']})"
            )
            lines.append(f"- BSSID: `{audit['bssid']}`")
            lines.append(f"- Security: {audit['security']}")
            for finding in audit["findings"]:
                lines.append(
                    f"- **{finding['severity'].upper()}:** {finding['title']} — {finding['recommendation']}"
                )
            lines.append("")
    else:
        lines.append("No visible networks were available for audit.\n")

    if data["wifi_security_audit"].get("congested_channels"):
        lines.append("### Congested Channels")
        for item in data["wifi_security_audit"]["congested_channels"]:
            lines.append(f"- Channel {item['channel']}: {item['network_count']} networks")
        lines.append("")

    lines.append("## Channel Recommendation")
    channel = data.get("channel_recommendation", {})
    lines.append(f"- Recommended 2.4 GHz channel: **{channel.get('recommended_2_4_ghz_channel')}**")
    lines.append(f"- Recommended 5 GHz channel: **{channel.get('recommended_5_ghz_channel')}**")
    lines.append(f"- {channel.get('note', '')}")
    lines.append("")

    if "router_check" in data:
        router = data["router_check"]
        lines.append("## Router Security Check")
        if router.get("error"):
            lines.append(f"- {router['error']}")
        else:
            lines.append(f"- Gateway: `{router['gateway']}`")
            lines.append(f"- Score: **{router['score']}/100 ({router['rating']})**")
            lines.append(f"- Open checked ports: `{_markdown_value(router['open_ports'])}`")
            for finding in router["findings"]:
                lines.append(
                    f"- **{finding['severity'].upper()}:** {finding['title']} — {finding['recommendation']}"
                )
        lines.append("")

    if "connected_devices" in data:
        lines.append("## Connected Devices")
        for message in data["connected_devices"].get("messages", []):
            lines.append(f"> {message}")
        devices = data["connected_devices"].get("devices", [])
        if devices:
            lines.append("")
            lines.append("| IP | MAC | Vendor | Hostname | Role |")
            lines.append("|---|---|---|---|---|")
            for device in devices:
                lines.append(
                    f"| `{device['ip']}` | `{device['mac']}` | {_markdown_value(device.get('vendor'))} | {_markdown_value(device['hostname'])} | {device['role']} |"
                )
        else:
            lines.append("\nNo devices were discovered.")
        lines.append("")

    lines.append("## Diagnostics")
    lines.append("```json")
    lines.append(json.dumps(data["diagnostics"], indent=2, ensure_ascii=False))
    lines.append("```")
    lines.append("")

    lines.append("## Recommendations")
    for recommendation in data["wifi_security_audit"].get("recommendations", []):
        lines.append(f"- {recommendation}")
    lines.append("")
    lines.append("## Limitations")
    lines.append("- Android/Termux WiFi scanning requires Termux:API, WiFi, Location, and location permission.")
    lines.append("- Android normally does not provide monitor mode or packet injection in Termux.")
    lines.append("- Some devices block ping and may not appear in device discovery.")
    lines.append("- This toolkit does not crack passwords, capture handshakes, deauthenticate clients, or attack third-party networks.")
    lines.append("")
    return "\n".join(lines)


def render_html(data: dict[str, Any]) -> str:
    markdown = render_markdown(data)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WiFi Security Toolkit Report</title>
<style>
body{{font-family:system-ui,Arial,sans-serif;max-width:980px;margin:24px auto;padding:0 16px;line-height:1.55;color:#17202a;background:#f7f9fb}}
pre{{white-space:pre-wrap;background:white;border:1px solid #d5dde5;border-radius:12px;padding:20px;overflow:auto}}
h1{{color:#075985}}
</style></head><body>
<h1>WiFi Security Toolkit Report</h1>
<pre>{html.escape(markdown)}</pre>
</body></html>"""


def write_simple_pdf(path: Path, text: str) -> None:
    """Write a small dependency-free PDF report (ASCII-safe)."""
    lines: list[str] = []
    for raw in text.splitlines():
        clean = raw.encode("ascii", "replace").decode("ascii")
        lines.extend(textwrap.wrap(clean, width=92) or [""])
    pages = [lines[i:i + 48] for i in range(0, len(lines), 48)] or [["WiFi Security Toolkit Report"]]

    def esc(value: str) -> str:
        return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    objects: list[bytes] = []
    # 1 catalog, 2 pages, 3 font; page/content objects follow.
    page_ids = [4 + i * 2 for i in range(len(pages))]
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode())
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    for i, page_lines in enumerate(pages):
        content_id = page_ids[i] + 1
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>".encode()
        )
        stream_lines = ["BT", "/F1 10 Tf", "42 800 Td", "14 TL"]
        for line in page_lines:
            stream_lines.append(f"({esc(line)}) Tj")
            stream_lines.append("T*")
        stream_lines.append("ET")
        stream = "\n".join(stream_lines).encode("ascii", "replace")
        objects.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")

    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, obj in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode())
        output.extend(obj)
        output.extend(b"\nendobj\n")
    xref = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode())
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode())
    output.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    path.write_bytes(output)


def generate_report(
    include_devices: bool = False,
    output_dir: Optional[Path] = None,
) -> tuple[Path, Path, Path, Path, dict[str, Any]]:
    directory = output_dir or REPORTS_DIR
    directory.mkdir(parents=True, exist_ok=True)
    data = collect_report_data(include_devices=include_devices)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    markdown_path = directory / f"wifi_security_report_{timestamp}.md"
    json_path = directory / f"wifi_security_report_{timestamp}.json"
    html_path = directory / f"wifi_security_report_{timestamp}.html"
    pdf_path = directory / f"wifi_security_report_{timestamp}.pdf"
    markdown = render_markdown(data)
    markdown_path.write_text(markdown, encoding="utf-8")
    json_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    html_path.write_text(render_html(data), encoding="utf-8")
    write_simple_pdf(pdf_path, markdown)
    return markdown_path, json_path, html_path, pdf_path, data
