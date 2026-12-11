import json
import tempfile
import unittest
from pathlib import Path

from modules.password_checker import check_password_strength
from modules.advanced import channel_recommendation, generate_password, vendor_for_mac, wifi_qr_payload
from modules.i18n import TEXT, t
from modules.network_analyzer import parse_gateway_from_route
from modules.report_generator import render_html, render_markdown, write_simple_pdf
from modules.security_audit import audit_network, audit_networks
from modules.wifi_scanner import (
    WifiNetwork,
    frequency_to_channel,
    normalize_security,
    parse_iw_scan,
    parse_iwlist_scan,
    parse_nmcli_scan,
    parse_termux_scan,
)


class ScannerParserTests(unittest.TestCase):
    def test_frequency_to_channel(self):
        self.assertEqual(frequency_to_channel(2412), 1)
        self.assertEqual(frequency_to_channel(2437), 6)
        self.assertEqual(frequency_to_channel(5180), 36)

    def test_normalize_security(self):
        self.assertEqual(normalize_security(""), "Open")
        self.assertIn("WPA3", normalize_security("[WPA3-SAE-CCMP]"))
        self.assertIn("WEP", normalize_security("WEP"))

    def test_parse_termux(self):
        payload = json.dumps([
            {
                "ssid": "HomeWiFi",
                "bssid": "aa:bb:cc:dd:ee:ff",
                "frequency_mhz": 5180,
                "rssi": -45,
                "capabilities": "[WPA2-PSK-CCMP][WPA3-SAE-CCMP]",
            }
        ])
        networks = parse_termux_scan(payload)
        self.assertEqual(len(networks), 1)
        self.assertEqual(networks[0].ssid, "HomeWiFi")
        self.assertEqual(networks[0].channel, 36)
        self.assertIn("WPA3", networks[0].security)

    def test_parse_nmcli_escaped_bssid(self):
        payload = r"HomeWiFi:AA\:BB\:CC\:DD\:EE\:FF:6:2437 MHz:82:WPA2"
        networks = parse_nmcli_scan(payload)
        self.assertEqual(networks[0].bssid, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(networks[0].signal_percent, 82)

    def test_parse_iw(self):
        payload = """
BSS aa:bb:cc:dd:ee:ff(on wlan0)
        freq: 2437
        signal: -50.00 dBm
        SSID: TestNet
        RSN:     * Version: 1
        DS Parameter set: channel 6
"""
        networks = parse_iw_scan(payload)
        self.assertEqual(networks[0].ssid, "TestNet")
        self.assertEqual(networks[0].security, "WPA2")

    def test_parse_iwlist(self):
        payload = """
          Cell 01 - Address: AA:BB:CC:DD:EE:FF
                    Channel:11
                    Frequency:2.462 GHz (Channel 11)
                    Quality=70/70  Signal level=-40 dBm
                    Encryption key:on
                    ESSID:"Legacy"
                    IE: IEEE 802.11i/WPA2 Version 1
"""
        networks = parse_iwlist_scan(payload)
        self.assertEqual(networks[0].ssid, "Legacy")
        self.assertEqual(networks[0].channel, 11)


class SecurityTests(unittest.TestCase):
    def test_open_network_scores_poorly(self):
        network = WifiNetwork("Open", "aa:bb:cc:dd:ee:ff", 1, 2412, -40, 90, "Open", "test")
        self.assertLess(audit_network(network)["score"], 50)

    def test_wpa3_network_scores_well(self):
        network = WifiNetwork("Home", "aa:bb:cc:dd:ee:ff", 36, 5180, -45, 90, "WPA3 + AES/CCMP", "test")
        self.assertGreaterEqual(audit_network(network)["score"], 90)

    def test_duplicate_ssid_warning(self):
        networks = [
            WifiNetwork("Home", "aa:bb:cc:dd:ee:01", 1, 2412, -40, 90, "Open", "test"),
            WifiNetwork("Home", "aa:bb:cc:dd:ee:02", 6, 2437, -50, 80, "WPA2", "test"),
        ]
        self.assertEqual(len(audit_networks(networks)["duplicate_ssid_warnings"]), 1)

    def test_password_strength(self):
        weak = check_password_strength("password123")
        strong = check_password_strength("River!Mountain#2026?BlueSky")
        self.assertLess(weak["score"], strong["score"])
        self.assertGreaterEqual(strong["score"], 70)


class ReportTests(unittest.TestCase):
    def test_render_markdown(self):
        data = {
            "generated_at_utc": "2026-01-01T00:00:00+00:00",
            "authorized_use_notice": "Authorized use only.",
            "system": {"environment": "Test"},
            "dependencies": {"python3": True},
            "network": {
                "hostname": "phone",
                "local_ip_addresses": ["192.168.1.10"],
                "gateway": "192.168.1.1",
                "dns_servers": ["192.168.1.1"],
                "interfaces": [],
            },
            "wifi_scan": {"messages": [], "networks": []},
            "wifi_security_audit": {"audits": [], "congested_channels": [], "recommendations": ["Use WPA3."]},
            "channel_recommendation": {"recommended_2_4_ghz_channel": 6, "recommended_5_ghz_channel": 36, "note": "Prefer 5 GHz."},
            "diagnostics": {"dns_lookup": {"success": True}},
        }
        markdown = render_markdown(data)
        self.assertIn("# WiFi Security Toolkit Report", markdown)
        self.assertIn("Use WPA3", markdown)


if __name__ == "__main__":
    unittest.main()


class V11Tests(unittest.TestCase):
    def test_gateway_route_parsing(self):
        self.assertEqual(parse_gateway_from_route("default via 192.168.0.1 dev wlan0"), "192.168.0.1")
        self.assertEqual(parse_gateway_from_route("1.1.1.1 via 192.168.0.1 dev wlan0 src 192.168.0.10"), "192.168.0.1")

    def test_channel_recommendation(self):
        networks = [
            WifiNetwork("A", "aa:bb:cc:dd:ee:01", 1, 2412, -50, 80, "WPA2", "test"),
            WifiNetwork("B", "aa:bb:cc:dd:ee:02", 1, 2412, -55, 70, "WPA2", "test"),
            WifiNetwork("C", "aa:bb:cc:dd:ee:03", 6, 2437, -60, 60, "WPA2", "test"),
        ]
        self.assertEqual(channel_recommendation(networks)["recommended_2_4_ghz_channel"], 11)

    def test_vendor_and_randomized_mac(self):
        self.assertEqual(vendor_for_mac("02:11:22:33:44:55"), "Randomized/private MAC")
        self.assertIn("Raspberry Pi", vendor_for_mac("dc:a6:32:11:22:33"))

    def test_password_generator_and_qr_payload(self):
        password = generate_password(24)
        self.assertEqual(len(password), 24)
        self.assertGreaterEqual(check_password_strength(password)["score"], 70)
        self.assertEqual(wifi_qr_payload("Home;WiFi", "p@ss:word"), r"WIFI:T:WPA;S:Home\;WiFi;P:p@ss\:word;;")

    def test_languages(self):
        self.assertEqual(set(TEXT), {"en", "ps", "fa"})
        self.assertNotEqual(t("scanner", "ps"), t("scanner", "en"))

    def test_html_and_pdf_report(self):
        data = {
            "generated_at_utc": "2026-01-01T00:00:00+00:00",
            "authorized_use_notice": "Authorized use only.",
            "system": {"environment": "Test"},
            "dependencies": {"python3": True},
            "network": {"hostname": "phone", "local_ip_addresses": [], "gateway": None, "dns_servers": [], "interfaces": []},
            "wifi_scan": {"messages": [], "networks": []},
            "wifi_security_audit": {"audits": [], "congested_channels": [], "recommendations": []},
            "channel_recommendation": {"recommended_2_4_ghz_channel": 6, "recommended_5_ghz_channel": 36, "note": "Test"},
            "diagnostics": {},
        }
        self.assertIn("WiFi Security Toolkit Report", render_html(data))
        with tempfile.TemporaryDirectory() as tmp:
            pdf = Path(tmp) / "report.pdf"
            write_simple_pdf(pdf, render_markdown(data))
            self.assertTrue(pdf.read_bytes().startswith(b"%PDF"))
