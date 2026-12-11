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
    enrich_devices,
    generate_password,
    save_scan_history,
    selected_network_audit,
    signal_history,
    speed_ping_dns_test,
)
from modules.device_discovery import discover_devices, display_devices
from modules.i18n import LANGUAGES, get_language, set_language, t
from modules.network_analyzer import display_diagnostics, display_network_information, gateway_detection
from modules.password_checker import check_password_strength, display_password_result
from modules.report_generator import generate_report
from modules.router_checker import check_router, display_router_check
from modules.security_audit import audit_networks, display_audit
from modules.wifi_scanner import display_networks, scan_wifi


VERSION = "1.1.0"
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
    print(
        f"{Colors.CYAN}{Colors.BOLD}"
        + r"""
 __        ___ _____ _   ____                       _ _
 \ \      / (_)_   _(_) / ___|  ___  ___ _   _ _ __(_) |_ _   _
  \ \ /\ / /| | | | | | \___ \ / _ \/ __| | | | '__| | __| | | |
   \ V  V / | | | | | |  ___) |  __/ (__| |_| | |  | | |_| |_| |
    \_/\_/  |_| |_| |_| |____/ \___|\___|\__,_|_|  |_|\__|\__, |
                                                         |___/
"""
        + f"                 T O O L K I T  v{VERSION}\n{Colors.RESET}"
    )
    print(f"Environment: {Colors.BOLD}{platform_info['environment']}{Colors.RESET}")
    print(f"{Colors.YELLOW}{t('authorized')}{Colors.RESET}")
    print(t("no_attack"))


def menu() -> None:
    items = [
        ("1", "scanner"), ("2", "network"), ("3", "audit"), ("4", "devices"),
        ("5", "router"), ("6", "password"), ("7", "diagnostics"), ("8", "report"),
        ("9", "system"), ("10", "selected"), ("11", "signal"), ("12", "channel"),
        ("13", "generator"), ("14", "qr"), ("15", "speed"), ("16", "history"),
        ("L", "language"),
    ]
    print(f"\n{Colors.BOLD}{t('main_menu')}{Colors.RESET}")
    for number, key in items:
        print(f"{Colors.GREEN}[{number}]{Colors.RESET} {t(key)}")
    print(f"{Colors.RED}[0]{Colors.RESET} {t('exit')}\n")


def action_wifi_scanner() -> None:
    print_heading(t("scanner"))
    networks, messages = scan_wifi()
    display_networks(networks, messages)
    if networks:
        print_key_values({"scan_history": save_scan_history(networks)})


def action_network_analyzer() -> None:
    print_heading(t("network"))
    display_network_information()


def action_security_audit() -> None:
    print_heading(t("audit"))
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
    print_heading(t("devices"))
    if not _confirm_authorized("discover devices"):
        print("Cancelled.")
        return
    devices, messages = discover_devices()
    devices = enrich_devices(devices)
    display_devices(devices, messages)
    print_key_values({"new_device_check": check_new_devices(devices, update_known=False)})
    if ask_yes_no("Save these as known devices?", default=False):
        print_key_values(check_new_devices(devices, update_known=True))


def action_router_checker() -> None:
    print_heading(t("router"))
    if not _confirm_authorized("check common router management ports"):
        print("Cancelled.")
        return

    detected = gateway_detection()
    gateway = detected.get("address")
    print(f"Detected gateway: {gateway or 'not detected'} ({detected.get('confidence')})")
    entered = input("Router IP [Enter = detected]: ").strip()
    if entered:
        gateway = entered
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


def action_password_checker() -> None:
    print_heading(t("password"))
    print("Your password is hidden while typing, analyzed locally, and never saved.")
    try:
        password = getpass.getpass("Enter password to check: ")
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        return
    display_password_result(check_password_strength(password))


def action_diagnostics() -> None:
    print_heading(t("diagnostics"))
    display_diagnostics()


def action_report() -> None:
    print_heading(t("report"))
    include_devices = False
    if ask_yes_no("Include connected-device discovery in the report?", default=False):
        include_devices = _confirm_authorized("discover devices for the report")
    markdown_path, json_path, html_path, pdf_path, _ = generate_report(include_devices=include_devices)
    print(f"{Colors.GREEN}Report created successfully.{Colors.RESET}")
    print(f"Markdown: {markdown_path}")
    print(f"JSON:     {json_path}")
    print(f"HTML:     {html_path}")
    print(f"PDF:      {pdf_path}")


def action_system_information() -> None:
    print_heading(t("system"))
    print_key_values(detect_platform())
    print(f"\n{Colors.BOLD}Dependency check:{Colors.RESET}")
    for name, available in dependency_status(DEPENDENCIES).items():
        status = f"{Colors.GREEN}available{Colors.RESET}" if available else f"{Colors.RED}missing{Colors.RESET}"
        print(f"  {name:<32} {status}")
    print("\nIf required tools are missing, run: bash install.sh")



def action_selected_network() -> None:
    print_heading(t("selected"))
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
    print_heading(t("signal"))
    print("Taking 5 samples. Android may throttle scans; this can take a few seconds.")
    result = signal_history(samples=5, delay_seconds=2)
    print_key_values({"summary": result["summary"]})


def action_channel() -> None:
    print_heading(t("channel"))
    networks, messages = scan_wifi()
    display_networks(networks, messages)
    print_key_values(channel_recommendation(networks))


def action_password_generator() -> None:
    print_heading(t("generator"))
    entered = input("Length [20]: ").strip()
    length = int(entered) if entered.isdigit() else 20
    password = generate_password(length)
    print(f"\nGenerated password: {Colors.BOLD}{password}{Colors.RESET}")
    display_password_result(check_password_strength(password))
    print("Store it safely. It was not saved by the toolkit.")


def action_wifi_qr() -> None:
    print_heading(t("qr"))
    print("Enter only your own WiFi details. The password is used locally to create the QR payload/image.")
    ssid = input("WiFi name (SSID): ").strip()
    if not ssid:
        print("SSID is required.")
        return
    password = getpass.getpass("WiFi password: ")
    security = input("Security [WPA/WEP/nopass, default WPA]: ").strip() or "WPA"
    print_key_values(create_wifi_qr(ssid, password, security))


def action_speed() -> None:
    print_heading(t("speed"))
    if not ask_yes_no("This uses about 1 MB of data. Continue?", default=True):
        return
    print_key_values(speed_ping_dns_test())


def action_history() -> None:
    print_heading(t("history"))
    networks, messages = scan_wifi()
    display_networks(networks, messages)
    if networks:
        print_key_values({"scan_history": save_scan_history(networks)})
    if _confirm_authorized("check for new devices"):
        devices, device_messages = discover_devices()
        devices = enrich_devices(devices)
        display_devices(devices, device_messages)
        print_key_values({"new_device_check": check_new_devices(devices, update_known=False)})
        if ask_yes_no("Save these as known devices?", default=False):
            print_key_values(check_new_devices(devices, update_known=True))


def action_language() -> None:
    print_heading(t("language"))
    print("[1] English")
    print("[2] پښتو")
    print("[3] دری")
    choice = input("Select language: ").strip()
    language = {"1": "en", "2": "ps", "3": "fa", "en": "en", "ps": "ps", "fa": "fa"}.get(choice.lower())
    if not language:
        print("Invalid language.")
        return
    set_language(language)
    print(f"Language saved: {LANGUAGES[language]}")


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
    "l": action_language,
}


def interactive() -> int:
    banner()
    while True:
        menu()
        try:
            choice = input(f"{Colors.CYAN}{t('select')} [0-16/L]: {Colors.RESET}").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye.")
            return 0

        if choice == "0":
            print("Goodbye. Stay safe and test only authorized networks.")
            return 0
        action = ACTIONS.get(choice)
        if action is None:
            print(f"{Colors.RED}Invalid option. Choose 0-16 or L.{Colors.RESET}")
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
    group.add_argument("--report", action="store_true", help="Generate Markdown and JSON reports")
    group.add_argument("--system", action="store_true", help="Show system and dependency information")
    group.add_argument("--selected-audit", action="store_true", help="Select a scanned WiFi network for detailed audit")
    group.add_argument("--signal-history", action="store_true", help="Take repeated signal samples")
    group.add_argument("--channel", action="store_true", help="Recommend a WiFi channel")
    group.add_argument("--generate-password", action="store_true", help="Generate a strong password locally")
    group.add_argument("--wifi-qr", action="store_true", help="Create QR payload/image for your own WiFi")
    group.add_argument("--speed-test", action="store_true", help="Run ping, DNS, and approximate download test")
    group.add_argument("--history", action="store_true", help="Save/compare scan history and optionally check new devices")
    parser.add_argument(
        "--yes-authorized",
        action="store_true",
        help="Confirm authorization for --devices or --router in non-interactive use",
    )
    parser.add_argument("--router-ip", help="Manual router/gateway IP for --router")
    parser.add_argument("--language", choices=["en", "ps", "fa"], help="Set interface language")
    parser.add_argument(
        "--include-devices",
        action="store_true",
        help="Include device discovery with --report (requires --yes-authorized)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.language:
            set_language(args.language)
            print(f"Language saved: {LANGUAGES[args.language]}")
            return 0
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
            print_key_values({"new_device_check": check_new_devices(devices, update_known=False)})
        elif args.router:
            if not args.yes_authorized:
                print("Refusing router check without --yes-authorized confirmation.", file=sys.stderr)
                return 2
            display_router_check(check_router(gateway=args.router_ip))
        elif args.password_check:
            action_password_checker()
        elif args.diagnostics:
            action_diagnostics()
        elif args.report:
            if args.include_devices and not args.yes_authorized:
                print("Device discovery in a report requires --yes-authorized.", file=sys.stderr)
                return 2
            markdown_path, json_path, html_path, pdf_path, _ = generate_report(include_devices=args.include_devices)
            print(f"Markdown report: {markdown_path}")
            print(f"JSON report: {json_path}")
            print(f"HTML report: {html_path}")
            print(f"PDF report: {pdf_path}")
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
                print_key_values({"new_device_check": check_new_devices(devices, update_known=False)})
        else:
            return interactive()
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
