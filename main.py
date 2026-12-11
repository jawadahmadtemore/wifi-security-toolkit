#!/usr/bin/env python3
"""WiFi Security Toolkit — defensive, authorized-use terminal application.

Works on Android Termux, Kali Linux, Ubuntu, and Debian where the operating
system exposes the required information. It does not attack networks, crack
passwords, capture handshakes, deauthenticate clients, or use packet
injection.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import Any, Callable

from modules.common import (
    Colors,
    ask_yes_no,
    dependency_status,
    detect_platform,
    pause,
    print_heading,
    print_key_values,
)
from modules.advanced import (
    channel_recommendation,
    check_new_devices,
    create_wifi_qr,
    current_connected_wifi_for_qr,
    enrich_devices,
    generate_password,
    save_scan_history,
    selected_network_audit,
    signal_history,
    speed_ping_dns_test,
)
from modules.backup import create_backup, restore_backup
from modules.credential_auditor import (
    analyze_candidate_passwords,
    analyze_single_password,
    attempt_single_connection,
    check_rate_limit,
    generate_credential_report,
    network_summary,
)
from modules.core import (
    VERSION,
    CoreEngine,
    ModuleSpec,
    ToolkitError,
    dependency_report,
    validate_private_scope,
)
from modules.database import ToolkitDatabase
from modules.device_discovery import discover_devices, display_devices
from modules.monitoring import monitor_network
from modules.network_intelligence import enterprise_network_summary, network_topology
from modules.security_assessment import dns_security_check, firewall_audit, firmware_review, tls_certificate_check
from modules.ui import TerminalUI
from modules.vulnerability import lookup_cve
from modules.i18n import t
from modules.network_analyzer import display_diagnostics, display_network_information, gateway_detection
from modules.password_checker import check_password_strength, display_password_result
from modules.report_generator import generate_report
from modules.router_checker import check_router, display_router_check
from modules.security_audit import audit_networks, display_audit
from modules.wifi_scanner import display_networks, scan_wifi


UI = TerminalUI()
DATABASE = ToolkitDatabase()
CORE = CoreEngine(database=DATABASE)
DEPENDENCIES = [
    "python3",
    "ping",
    "ip",
    "nmcli",
    "iw",
    "iwlist",
    "termux-wifi-scaninfo",
    "termux-wifi-connectioninfo",
]


def banner() -> None:
    platform_info = detect_platform()
    UI.banner(VERSION, platform_info["environment"], t("authorized"), t("no_attack"))
    if not UI.rich_available:
        UI.warning("Rich is not installed; using the standard-library terminal interface. Run bash install.sh for Rich.")


def menu() -> None:
    items = [
        ("1", "scanner"), ("2", "network"), ("3", "audit"), ("4", "devices"),
        ("5", "router"), ("6", "password"), ("7", "diagnostics"), ("8", "report"),
        ("9", "system"), ("10", "selected"), ("11", "signal"), ("12", "channel"),
        ("13", "generator"), ("14", "qr"), ("15", "speed"), ("16", "history"),
        ("17", "topology"), ("18", "inventory"), ("19", "firewall"),
        ("20", "dns_security"), ("21", "tls"), ("22", "cve"), ("23", "monitor"),
        ("24", "backup"), ("25", "dependencies"), ("26", "credential_audit"),
    ]
    UI.menu(t("main_menu"), [(number, t(key)) for number, key in items], t("exit"))


def action_wifi_scanner() -> None:
    UI.heading(t("scanner"))
    networks, messages = scan_wifi()
    display_networks(networks, messages)
    if networks:
        DATABASE.record_scan([network.to_dict() for network in networks])
        CORE.events.emit("wifi_scan", {"network_count": len(networks)})
        print_key_values({"scan_history": save_scan_history(networks)})


def action_network_analyzer() -> None:
    UI.heading(t("network"))
    display_network_information()
    print_key_values({"enterprise_network": enterprise_network_summary()})


def action_security_audit() -> None:
    UI.heading(t("audit"))
    networks, messages = scan_wifi()
    display_networks(networks, messages)
    display_audit(audit_networks(networks))


def _confirm_authorized(action: str) -> bool:
    print(
        f"{Colors.YELLOW}This will {action} on your current local network. "
        f"Continue only for a network you own or have explicit permission to assess.{Colors.RESET}"
    )
    return ask_yes_no("Do you confirm authorization?", default=False)


def action_connected_devices() -> None:
    UI.heading(t("devices"))
    if not _confirm_authorized("discover devices"):
        print("Cancelled.")
        return
    devices, messages = discover_devices()
    devices = enrich_devices(devices)
    display_devices(devices, messages)
    inventory = DATABASE.upsert_devices(devices, mark_known=False)
    print_key_values({"inventory": inventory, "new_device_check": check_new_devices(devices, update_known=False)})
    if inventory["new_devices"]:
        UI.warning(f"New/unknown device alert: {len(inventory['new_devices'])} new device(s) found.")
    if ask_yes_no("Save these as known devices?", default=False):
        print_key_values(DATABASE.upsert_devices(devices, mark_known=True))
        print_key_values(check_new_devices(devices, update_known=True))


def action_router_checker() -> None:
    UI.heading(t("router"))
    if not _confirm_authorized("check common router management ports"):
        print("Cancelled.")
        return

    detected = gateway_detection()
    gateway = detected.get("address")
    print(f"Detected gateway: {gateway or 'not detected'} ({detected.get('confidence')})")
    entered = input("Router IP [Enter = detected]: ").strip()
    if entered:
        gateway = validate_private_scope(entered)
    elif gateway:
        gateway = validate_private_scope(gateway)
    manual_answers: dict[str, bool] = {}
    if ask_yes_no("Answer a short manual router-hardening checklist?", default=True):
        manual_answers = {
            "wps_enabled": ask_yes_no("Is WPS enabled?"),
            "remote_admin_enabled": ask_yes_no("Is remote/WAN administration enabled?"),
            "default_admin_password": ask_yes_no("Are you still using the default router admin password?"),
            "firmware_updated": ask_yes_no("Is router firmware up to date?", default=True),
            "wpa3_or_wpa2_aes": ask_yes_no("Is WiFi set to WPA3 or WPA2-AES only?", default=True),
            "guest_network_separate": ask_yes_no("Do guests/IoT devices use a separate network?"),
        }
    display_router_check(check_router(gateway=gateway, manual_answers=manual_answers))
    if ask_yes_no("Review router firmware version?", default=False):
        vendor = input("Router vendor: ").strip()
        model = input("Router model: ").strip()
        current = input("Current firmware version: ").strip()
        latest = input("Latest official version (if known): ").strip()
        print_key_values({"firmware_review": firmware_review(vendor, model, current, latest)})


def action_password_checker() -> None:
    UI.heading(t("password"))
    print("Your password is hidden while typing, analyzed locally, and never saved.")
    try:
        password = getpass.getpass("Enter password to check: ")
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        return
    display_password_result(check_password_strength(password))


def action_diagnostics() -> None:
    UI.heading(t("diagnostics"))
    display_diagnostics()


def action_report() -> None:
    UI.heading(t("report"))
    include_devices = False
    if ask_yes_no("Include connected-device discovery in the report?", default=False):
        include_devices = _confirm_authorized("discover devices for the report")
    markdown_path, json_path, html_path, pdf_path, csv_path, _ = generate_report(include_devices=include_devices)
    print(f"{Colors.GREEN}Report created successfully.{Colors.RESET}")
    print(f"Markdown: {markdown_path}")
    print(f"JSON:     {json_path}")
    print(f"HTML:     {html_path}")
    print(f"PDF:      {pdf_path}")
    print(f"CSV:      {csv_path}")


def action_system_information() -> None:
    UI.heading(t("system"))
    print_key_values(detect_platform())
    print(f"\n{Colors.BOLD}Dependency check:{Colors.RESET}")
    for name, available in dependency_status(DEPENDENCIES).items():
        status = f"{Colors.GREEN}available{Colors.RESET}" if available else f"{Colors.RED}missing{Colors.RESET}"
        print(f"  {name:<32} {status}")
    print_key_values({"enterprise_core": CORE.status(), "database": DATABASE.summary()})
    print("\nIf required tools are missing, run: bash install.sh")



def action_selected_network() -> None:
    UI.heading(t("selected"))
    networks, messages = scan_wifi()
    display_networks(networks, messages)
    if not networks:
        return
    choice = input("Select network number: ").strip()
    try:
        network = networks[int(choice) - 1]
    except (ValueError, IndexError):
        print("Invalid network number.")
        return
    print_key_values(selected_network_audit(network, networks))


def action_signal_history() -> None:
    UI.heading(t("signal"))
    print("Taking 5 samples. Android may throttle scans; this can take a few seconds.")
    result = signal_history(samples=5, delay_seconds=2)
    print_key_values({"summary": result["summary"]})


def action_channel() -> None:
    UI.heading(t("channel"))
    networks, messages = scan_wifi()
    display_networks(networks, messages)
    print_key_values(channel_recommendation(networks))


def action_password_generator() -> None:
    UI.heading(t("generator"))
    try:
        entered = input("Length [20]: ").strip()
    except EOFError:
        entered = ""
    length = int(entered) if entered.isdigit() else 20
    password = generate_password(length)
    print(f"\nGenerated password: {Colors.BOLD}{password}{Colors.RESET}")
    display_password_result(check_password_strength(password))
    print("Store it safely. It was not saved by the toolkit.")


def action_wifi_qr() -> None:
    UI.heading(t("qr"))
    print("Create a QR code for your own WiFi. The password is used locally only.")
    print("[1] Current connected WiFi (automatic SSID/security)")
    print("[2] Enter WiFi details manually")
    print("[0] Back")
    try:
        choice = input("Select an option [0-2]: ").strip()
    except EOFError:
        return
    if choice == "0":
        return
    if choice == "1":
        current = current_connected_wifi_for_qr()
        if not current.get("connected"):
            print(current.get("error") or "No currently connected WiFi was detected.")
            print("Connect to your WiFi first, or choose manual entry.")
            return
        ssid = str(current["ssid"])
        security = str(current.get("security") or "WPA")
        print(f"Connected WiFi detected: {ssid}")
        print(f"Security detected: {security}")
        if security == "NOPASS":
            password = ""
        else:
            print("Android does not expose the saved WiFi password to Termux.")
            try:
                password = getpass.getpass("Enter this WiFi password (hidden): ")
            except EOFError:
                password = ""
            if not password:
                print("Password is required to create the QR code.")
                return
        print_key_values(create_wifi_qr(ssid, password, security))
        return
    if choice != "2":
        print("Invalid option. Choose 0-2.")
        return
    try:
        ssid = input("WiFi name (SSID): ").strip()
    except EOFError:
        print("SSID is required.")
        return
    if not ssid:
        print("SSID is required.")
        return
    try:
        password = getpass.getpass("WiFi password (hidden): ")
    except EOFError:
        password = ""
    try:
        security = input("Security [WPA/WEP/nopass, default WPA]: ").strip() or "WPA"
    except EOFError:
        security = "WPA"
    print_key_values(create_wifi_qr(ssid, password, security))

def action_speed() -> None:
    UI.heading(t("speed"))
    if not ask_yes_no("This uses about 1 MB of data. Continue?", default=True):
        return
    print_key_values(speed_ping_dns_test())


def action_history() -> None:
    UI.heading(t("history"))
    networks, messages = scan_wifi()
    display_networks(networks, messages)
    if networks:
        print_key_values({"scan_history": save_scan_history(networks)})
    if _confirm_authorized("check for new devices"):
        devices, device_messages = discover_devices()
        devices = enrich_devices(devices)
        display_devices(devices, device_messages)
        inventory = DATABASE.upsert_devices(devices, mark_known=False)
        print_key_values({"inventory": inventory, "new_device_check": check_new_devices(devices, update_known=False)})
        if ask_yes_no("Save these as known devices?", default=False):
            print_key_values(DATABASE.upsert_devices(devices, mark_known=True))
            print_key_values(check_new_devices(devices, update_known=True))



def action_topology() -> None:
    UI.heading(t("topology"))
    devices = None
    if ask_yes_no("Include authorized connected-device discovery?", default=False):
        if not _confirm_authorized("discover devices for topology"):
            return
        found, messages = discover_devices()
        devices = enrich_devices(found)
        display_devices(devices, messages)
        DATABASE.upsert_devices(devices, mark_known=False)
    topology = network_topology(devices)
    print(topology["topology_text"])
    print_key_values({key: value for key, value in topology.items() if key != "topology_text"})


def action_inventory() -> None:
    UI.heading(t("inventory"))
    devices = DATABASE.list_devices()
    if devices:
        UI.table(
            "Device Inventory",
            ["IP", "MAC", "Vendor", "Hostname", "Known", "Last Seen"],
            [
                [d.get("ip"), d.get("mac"), d.get("vendor"), d.get("hostname"), d.get("known"), d.get("last_seen_utc")]
                for d in devices
            ],
        )
    else:
        UI.warning("No devices in inventory yet. Run Connected Devices with authorization first.")
    print_key_values({"database": DATABASE.summary(), "recent_history": DATABASE.device_history(limit=20)})


def action_firewall() -> None:
    UI.heading(t("firewall"))
    result = firewall_audit()
    if not result.get("supported"):
        UI.unsupported("Firewall configuration audit", result.get("alternative"))
    print_key_values(result)


def action_dns_security() -> None:
    UI.heading(t("dns_security"))
    hostname = input("Hostname [example.com]: ").strip() or "example.com"
    print_key_values(dns_security_check(hostname))


def action_tls() -> None:
    UI.heading(t("tls"))
    hostname = input("Hostname (example: example.com): ").strip()
    if not hostname:
        UI.error("Hostname is required.")
        return
    print_key_values(tls_certificate_check(hostname))


def action_cve() -> None:
    UI.heading(t("cve"))
    query = input("CVE ID or vendor/product keyword: ").strip()
    if not query:
        UI.error("CVE ID or keyword is required.")
        return
    result = lookup_cve(query, database=DATABASE)
    print_key_values(result)
    print_key_values({"vulnerability_history": DATABASE.vulnerability_history(limit=10)})


def action_monitor(duration: float = 60, interval: float = 5, include_devices: bool = False, authorized: bool = False) -> None:
    UI.heading(t("monitor"))
    if include_devices and not authorized:
        authorized = _confirm_authorized("discover devices during monitoring")
        if not authorized:
            include_devices = False
    result = monitor_network(
        duration_seconds=duration,
        interval_seconds=interval,
        include_devices=include_devices,
        authorized=authorized,
        database=DATABASE,
        event_manager=CORE.events,
    )
    print_key_values(result)


def action_backup() -> None:
    UI.heading(t("backup"))
    print("[1] Create backup")
    print("[2] Restore backup")
    choice = input("Select [1/2]: ").strip()
    if choice == "1":
        print_key_values(create_backup())
    elif choice == "2":
        path = input("Backup ZIP path: ").strip()
        if not path:
            UI.error("Backup path is required.")
            return
        if ask_yes_no("Restore will overwrite matching config/data/reports/logs files. Continue?", default=False):
            print_key_values(restore_backup(Path(path).expanduser()))
    else:
        UI.error("Invalid backup option.")


def action_dependencies() -> None:
    UI.heading(t("dependencies"))
    print_key_values(dependency_report())


def action_credential_audit(candidate_file: str | None = None, force_report: bool = False) -> None:
    """WiFi Credential Security Auditor.

    Candidate lists are analyzed locally only and are never tested against
    a network. At most one password may be tested per run, after explicit
    authorization, subject to a persisted cooldown.
    """
    UI.heading(t("credential_audit"))
    print(
        "Candidate password lists are analyzed LOCALLY ONLY and are never "
        "tested against a network.\n"
        "Only ONE password you provide may be tested, once, on a network "
        "you own or are explicitly authorized to test."
    )
    networks, messages = scan_wifi()
    display_networks(networks, messages)
    if not networks:
        return
    try:
        choice = input("Select network number: ").strip()
        network = networks[int(choice) - 1]
    except (ValueError, IndexError, EOFError):
        UI.error("Invalid network number.")
        return
    summary = network_summary(network)
    print_key_values({"selected_network": summary})

    candidate_analysis = None
    path_text = candidate_file
    if not path_text and ask_yes_no(
        "Analyze a candidate password file locally (never tested against the network)?",
        default=False,
    ):
        path_text = input("Candidate file path: ").strip()
    if path_text:
        try:
            candidate_analysis = analyze_candidate_passwords(
                Path(path_text).expanduser(), ssid=summary["ssid"]
            )
            print_key_values({"candidate_analysis_local_only": candidate_analysis})
        except OSError as exc:
            UI.error(f"Could not read candidate file: {exc}")

    single_analysis = None
    attempt_result = None
    if ask_yes_no(
        "Test ONE password you own with a single authorized connection attempt?",
        default=False,
    ):
        rate = check_rate_limit(DATABASE, CORE.config.all())
        if not rate["allowed"]:
            UI.warning(
                f"Cooldown active: wait {rate['wait_seconds']} seconds before "
                "another single attempt. No attempt was made."
            )
            attempt_result = {
                "status": "rate_limited", "attempts_made": 0,
                "message": f"Cooldown active; wait {rate['wait_seconds']} seconds.",
                "platform": "termux" if summary.get("source") == "Termux:API" else "linux",
            }
        else:
            print(
                "Type AUTHORIZED only if you own this network or have explicit "
                "permission to test it."
            )
            confirmation = input("Type AUTHORIZED: ").strip()
            ssid_retyped = input(f"Re-type the selected SSID exactly ({summary['ssid']}): ").strip()
            if confirmation != "AUTHORIZED" or ssid_retyped != summary["ssid"]:
                UI.error("Authorization not confirmed. No attempt was made.")
                attempt_result = {
                    "status": "refused", "attempts_made": 0,
                    "message": "Authorization confirmation/SSID re-entry failed.",
                    "platform": "unknown",
                }
            else:
                try:
                    password = getpass.getpass("Enter the ONE password to test (hidden): ")
                except (EOFError, KeyboardInterrupt):
                    print("\nCancelled. No attempt was made.")
                    password = ""
                if password:
                    single_analysis = analyze_single_password(password, summary["ssid"])
                    print_key_values({"single_password_analysis": single_analysis})
                    attempt_result = attempt_single_connection(
                        network,
                        password,
                        authorized=True,
                        ssid_retyped=ssid_retyped,
                        database=DATABASE,
                        config=CORE.config.all(),
                    )
                    password = ""
                    status = attempt_result["status"]
                    if status == "success":
                        print(f"{Colors.GREEN}SUCCESS: {attempt_result['message']}{Colors.RESET}")
                    elif status in {"failure", "error"}:
                        print(f"{Colors.RED}FAILED: {attempt_result['message']}{Colors.RESET}")
                    else:
                        UI.warning(attempt_result["message"])
                    CORE.events.emit(
                        "credential_audit_attempt",
                        {"status": status, "attempts_made": attempt_result["attempts_made"]},
                    )

    if force_report or ask_yes_no("Generate credential audit report (no passwords included)?", default=True):
        markdown_path, json_path, _ = generate_credential_report(
            network,
            candidate_analysis=candidate_analysis,
            single_analysis=single_analysis,
            attempt_result=attempt_result,
        )
        print(f"{Colors.GREEN}Credential audit report created.{Colors.RESET}")
        print(f"Markdown: {markdown_path}")
        print(f"JSON:     {json_path}")


def register_enterprise_modules() -> None:
    specs = [
        ModuleSpec("topology", "Network topology", action_topology),
        ModuleSpec("inventory", "Device inventory", action_inventory),
        ModuleSpec("firewall", "Firewall audit", action_firewall),
        ModuleSpec("dns-security", "DNS security checker", action_dns_security),
        ModuleSpec("tls", "TLS certificate checker", action_tls),
        ModuleSpec("cve", "CVE lookup", action_cve),
        ModuleSpec("monitor", "Live network monitor", action_monitor),
        ModuleSpec("backup", "Backup/restore", action_backup),
        ModuleSpec("dependencies", "Dependency checker", action_dependencies),
        ModuleSpec("credential-audit", "WiFi credential security auditor",
                   action_credential_audit, requires_authorization=True),
    ]
    for spec in specs:
        CORE.modules.register(spec)


register_enterprise_modules()


ACTIONS: dict[str, Callable[[], None]] = {
    "1": action_wifi_scanner,
    "2": action_network_analyzer,
    "3": action_security_audit,
    "4": action_connected_devices,
    "5": action_router_checker,
    "6": action_password_checker,
    "7": action_diagnostics,
    "8": action_report,
    "9": action_system_information,
    "10": action_selected_network,
    "11": action_signal_history,
    "12": action_channel,
    "13": action_password_generator,
    "14": action_wifi_qr,
    "15": action_speed,
    "16": action_history,
    "17": action_topology,
    "18": action_inventory,
    "19": action_firewall,
    "20": action_dns_security,
    "21": action_tls,
    "22": action_cve,
    "23": lambda: action_monitor(
        duration=float(input("Duration seconds [60]: ").strip() or 60),
        interval=float(input("Interval seconds [5]: ").strip() or 5),
        include_devices=ask_yes_no("Include authorized new-device checks?", default=False),
    ),
    "24": action_backup,
    "25": action_dependencies,
    "26": action_credential_audit,
}


def interactive() -> int:
    banner()
    while True:
        menu()
        try:
            choice = input(f"{Colors.CYAN}{t('select')} [0-26]: {Colors.RESET}").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye.")
            return 0

        if choice == "0":
            print("Goodbye. Stay safe and test only authorized networks.")
            return 0
        action = ACTIONS.get(choice)
        if action is None:
            print(f"{Colors.RED}Invalid option. Choose 0-26.{Colors.RESET}")
            continue
        try:
            action()
        except KeyboardInterrupt:
            print("\nOperation cancelled.")
        except Exception as exc:  # Keep the menu alive after unexpected OS errors.
            print(f"{Colors.RED}Error: {exc}{Colors.RESET}")
        pause()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Defensive WiFi Security Toolkit for authorized networks."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--scan", action="store_true", help="Scan visible WiFi networks")
    group.add_argument("--network", action="store_true", help="Show local network information")
    group.add_argument("--audit", action="store_true", help="Scan and audit WiFi security")
    group.add_argument("--devices", action="store_true", help="Discover devices on your own private LAN")
    group.add_argument("--router", action="store_true", help="Check your own router/gateway")
    group.add_argument("--password-check", action="store_true", help="Check password strength locally")
    group.add_argument("--diagnostics", action="store_true", help="Run network diagnostics")
    group.add_argument("--report", action="store_true", help="Generate Markdown, JSON, HTML, PDF, and CSV reports")
    group.add_argument("--system", action="store_true", help="Show system and dependency information")
    group.add_argument("--selected-audit", action="store_true", help="Select a scanned WiFi network for detailed audit")
    group.add_argument("--signal-history", action="store_true", help="Take repeated signal samples")
    group.add_argument("--channel", action="store_true", help="Recommend a WiFi channel")
    group.add_argument("--generate-password", action="store_true", help="Generate a strong password locally")
    group.add_argument("--wifi-qr", action="store_true", help="Create QR payload/image for your own WiFi")
    group.add_argument("--speed-test", action="store_true", help="Run ping, DNS, and approximate download test")
    group.add_argument("--history", action="store_true", help="Save/compare scan history and optionally check new devices")
    group.add_argument("--monitor", action="store_true", help="Run bounded live network monitoring")
    group.add_argument("--topology", action="store_true", help="Show text network topology")
    group.add_argument("--inventory", action="store_true", help="Show SQLite device inventory")
    group.add_argument("--firewall", action="store_true", help="Audit host firewall configuration where supported")
    group.add_argument("--dns-security", nargs="?", const="example.com", metavar="HOST", help="Check DNS security for HOST")
    group.add_argument("--tls-check", metavar="HOST", help="Check SSL/TLS certificate for HOST")
    group.add_argument("--cve", metavar="ID_OR_KEYWORD", help="Look up CVE ID or keyword in NVD")
    group.add_argument("--backup", action="store_true", help="Create a safe backup ZIP")
    group.add_argument("--restore", metavar="PATH", help="Restore a toolkit backup ZIP")
    group.add_argument("--csv-report", action="store_true", help="Generate reports including CSV export")
    group.add_argument("--dependencies", action="store_true", help="Show dependency report")
    group.add_argument(
        "--credential-audit",
        action="store_true",
        help="WiFi Credential Security Auditor (interactive; candidate lists are local-only, "
        "at most one authorized connection attempt)",
    )
    parser.add_argument(
        "--yes-authorized",
        action="store_true",
        help="Confirm authorization for --devices or --router in non-interactive use",
    )
    parser.add_argument("--router-ip", help="Manual router/gateway IP for --router")
    parser.add_argument("--duration", type=float, default=60, help="Monitor duration in seconds")
    parser.add_argument("--interval", type=float, default=5, help="Monitor interval in seconds")
    parser.add_argument("--monitor-devices", action="store_true", help="Include device discovery in monitor (requires --yes-authorized)")
    parser.add_argument(
        "--candidate-file",
        metavar="PATH",
        help="Candidate password file for LOCAL analysis only (never tested against a network); "
        "with --credential-audit it pre-fills the candidate file",
    )
    parser.add_argument(
        "--credential-report",
        action="store_true",
        help="Always generate the credential audit report (contains no passwords)",
    )
    parser.add_argument(
        "--include-devices",
        action="store_true",
        help="Include device discovery with --report (requires --yes-authorized)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.scan:
            action_wifi_scanner()
        elif args.network:
            action_network_analyzer()
        elif args.audit:
            action_security_audit()
        elif args.devices:
            if not args.yes_authorized:
                print("Refusing device discovery without --yes-authorized confirmation.", file=sys.stderr)
                return 2
            devices, messages = discover_devices()
            devices = enrich_devices(devices)
            display_devices(devices, messages)
            print_key_values({"inventory": DATABASE.upsert_devices(devices, mark_known=False), "new_device_check": check_new_devices(devices, update_known=False)})
        elif args.router:
            if not args.yes_authorized:
                print("Refusing router check without --yes-authorized confirmation.", file=sys.stderr)
                return 2
            gateway = validate_private_scope(args.router_ip) if args.router_ip else None
            display_router_check(check_router(gateway=gateway))
        elif args.password_check:
            action_password_checker()
        elif args.diagnostics:
            action_diagnostics()
        elif args.report or args.csv_report:
            if args.include_devices and not args.yes_authorized:
                print("Device discovery in a report requires --yes-authorized.", file=sys.stderr)
                return 2
            markdown_path, json_path, html_path, pdf_path, csv_path, _ = generate_report(include_devices=args.include_devices)
            print(f"Markdown report: {markdown_path}")
            print(f"JSON report: {json_path}")
            print(f"HTML report: {html_path}")
            print(f"PDF report: {pdf_path}")
            print(f"CSV report: {csv_path}")
        elif args.system:
            action_system_information()
        elif args.selected_audit:
            action_selected_network()
        elif args.signal_history:
            action_signal_history()
        elif args.channel:
            action_channel()
        elif args.generate_password:
            action_password_generator()
        elif args.wifi_qr:
            action_wifi_qr()
        elif args.speed_test:
            print_key_values(speed_ping_dns_test())
        elif args.history:
            networks, messages = scan_wifi()
            display_networks(networks, messages)
            if networks:
                print_key_values({"scan_history": save_scan_history(networks)})
            if args.yes_authorized:
                devices, device_messages = discover_devices()
                devices = enrich_devices(devices)
                display_devices(devices, device_messages)
                print_key_values({"inventory": DATABASE.upsert_devices(devices, mark_known=False), "new_device_check": check_new_devices(devices, update_known=False)})
        elif args.monitor:
            if args.monitor_devices and not args.yes_authorized:
                print("Monitor device discovery requires --yes-authorized.", file=sys.stderr)
                return 2
            action_monitor(args.duration, args.interval, args.monitor_devices, args.yes_authorized)
        elif args.topology:
            devices = None
            if args.yes_authorized:
                found, messages = discover_devices()
                devices = enrich_devices(found)
                display_devices(devices, messages)
                DATABASE.upsert_devices(devices, mark_known=False)
            topology = network_topology(devices)
            print(topology["topology_text"])
            print_key_values({key: value for key, value in topology.items() if key != "topology_text"})
        elif args.inventory:
            action_inventory()
        elif args.firewall:
            action_firewall()
        elif args.dns_security:
            print_key_values(dns_security_check(args.dns_security))
        elif args.tls_check:
            print_key_values(tls_certificate_check(args.tls_check))
        elif args.cve:
            print_key_values(lookup_cve(args.cve, database=DATABASE))
        elif args.backup:
            print_key_values(create_backup())
        elif args.restore:
            print_key_values(restore_backup(Path(args.restore).expanduser()))
        elif args.dependencies:
            action_dependencies()
        elif args.credential_audit:
            action_credential_audit(
                candidate_file=args.candidate_file,
                force_report=args.credential_report,
            )
        elif args.candidate_file:
            # Local-only candidate analysis without selecting a network.
            analysis = analyze_candidate_passwords(Path(args.candidate_file).expanduser())
            print_key_values({"candidate_analysis_local_only": analysis})
        else:
            return interactive()
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130
    except ToolkitError as exc:
        CORE.logger.error("cli_error", {"error": str(exc)})
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        CORE.logger.error("unexpected_error", {"error": str(exc)})
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
