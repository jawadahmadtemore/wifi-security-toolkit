import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import main
from modules.backup import create_backup, restore_backup
from modules.core import (
    ConfigManager,
    CoreEngine,
    ModuleManager,
    ModuleSpec,
    ValidationError,
    dependency_report,
    redact,
    validate_hostname,
    validate_private_scope,
)
from modules.database import ToolkitDatabase
from modules.monitoring import bandwidth_rate, monitor_network
from modules.report_generator import build_risk_summary, render_csv
from modules.security_assessment import parse_certificate
from modules.vulnerability import build_nvd_url, cvss_category, lookup_cve, parse_nvd_response


class CoreTests(unittest.TestCase):
    def test_config_rejects_secrets_and_redacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = ConfigManager(Path(tmp) / "settings.json")
            config.set("language", "en")
            self.assertEqual(config.get("language"), "en")
            with self.assertRaises(ValidationError):
                config.set("api_key", "should-not-save")
        self.assertEqual(redact({"token": "abc", "nested": {"password": "x"}})["token"], "[REDACTED]")

    def test_legacy_language_config_normalizes_to_english(self):
        with tempfile.TemporaryDirectory() as tmp:
            for legacy in ("ps", "fa", "anything"):
                path = Path(tmp) / "settings.json"
                path.write_text(json.dumps({"language": legacy}), encoding="utf-8")
                self.assertEqual(ConfigManager(path).get("language"), "en")
            config = ConfigManager(Path(tmp) / "settings.json")
            config.set("language", "ps")
            self.assertEqual(config.get("language"), "en")

    def test_no_language_option_in_cli_or_menu(self):
        help_text = main.build_parser().format_help()
        self.assertNotIn("--language", help_text)
        self.assertNotIn("l", main.ACTIONS)

    def test_module_manager_authorization(self):
        manager = ModuleManager()
        manager.register(ModuleSpec("demo", "Demo", lambda: "ok", requires_authorization=True))
        with self.assertRaises(ValidationError):
            manager.run("demo")
        self.assertEqual(manager.run("demo", authorized=True), "ok")

    def test_validation_and_platform_dependencies(self):
        self.assertEqual(validate_hostname("Example.COM"), "example.com")
        self.assertEqual(validate_private_scope("192.168.1.1"), "192.168.1.1")
        with self.assertRaises(ValidationError):
            validate_private_scope("8.8.8.8")
        with self.assertRaises(ValidationError):
            validate_hostname("https://example.com/path")
        report = dependency_report()
        self.assertIn("commands", report)
        self.assertIn("python_packages", report)

    def test_core_engine_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = ConfigManager(Path(tmp) / "settings.json")
            db = ToolkitDatabase(Path(tmp) / "toolkit.db")
            engine = CoreEngine(config=config, database=db)
            engine.events.emit("test_event", {"ok": True})
            self.assertEqual(engine.status()["version"], "2.1.0")
            self.assertEqual(db.summary()["counts"]["events"], 1)


class DatabaseTests(unittest.TestCase):
    def test_inventory_new_unknown_and_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = ToolkitDatabase(Path(tmp) / "toolkit.db")
            device = {
                "ip": "192.168.1.20",
                "mac": "dc:a6:32:11:22:33",
                "hostname": "pi",
                "vendor": "Raspberry Pi",
                "role": "device",
            }
            first = db.upsert_devices([device])
            self.assertEqual(len(first["new_devices"]), 1)
            self.assertEqual(len(first["unknown_devices"]), 1)
            second = db.upsert_devices([device], mark_known=True)
            self.assertEqual(len(second["new_devices"]), 0)
            self.assertTrue(db.list_devices()[0]["known"])
            self.assertGreaterEqual(len(db.device_history()), 2)


class SecurityAndVulnerabilityTests(unittest.TestCase):
    def test_tls_certificate_parser(self):
        cert = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("organizationName", "Example CA"),),),
            "serialNumber": "123",
            "version": 3,
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Jan  1 00:00:00 2099 GMT",
            "subjectAltName": (("DNS", "example.com"), ("DNS", "*.example.com")),
        }
        parsed = parse_certificate(cert, "example.com")
        self.assertTrue(parsed["hostname_matches"])
        self.assertGreater(parsed["days_remaining"], 365)

    def test_cve_parsing_and_mocked_lookup(self):
        payload = {
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2026-12345",
                        "descriptions": [{"lang": "en", "value": "Example issue"}],
                        "published": "2026-01-01T00:00:00.000",
                        "lastModified": "2026-01-02T00:00:00.000",
                        "vulnStatus": "Analyzed",
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "type": "Primary",
                                    "cvssData": {
                                        "baseScore": 9.8,
                                        "baseSeverity": "CRITICAL",
                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    },
                                }
                            ]
                        },
                        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-79"}]}],
                        "references": [{"url": "https://example.com/advisory", "source": "vendor", "tags": ["Patch"]}],
                    }
                }
            ],
        }
        parsed = parse_nvd_response(payload, "CVE-2026-12345")
        self.assertEqual(parsed["vulnerabilities"][0]["severity"], "Critical")
        self.assertEqual(cvss_category(5.0), "Medium")
        self.assertIn("cveId=CVE-2026-12345", build_nvd_url("CVE-2026-12345"))

        def fake_transport(url, headers, timeout):
            self.assertIn("cveId=", url)
            return payload

        with tempfile.TemporaryDirectory() as tmp:
            db = ToolkitDatabase(Path(tmp) / "toolkit.db")
            result = lookup_cve("CVE-2026-12345", transport=fake_transport, database=db)
            self.assertEqual(result["saved_to_history"], 1)
            self.assertEqual(db.vulnerability_history()[0]["cve_id"], "CVE-2026-12345")


class MonitoringBackupReportTests(unittest.TestCase):
    def test_bandwidth_rate(self):
        rate = bandwidth_rate(
            {"rx_bytes": 0, "tx_bytes": 0},
            {"rx_bytes": 1_000_000, "tx_bytes": 500_000},
            1,
        )
        self.assertEqual(rate["download_mbps"], 8.0)
        self.assertEqual(rate["upload_mbps"], 4.0)

    def test_monitor_bounded_mocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = ToolkitDatabase(Path(tmp) / "toolkit.db")
            with patch("modules.monitoring.gateway_detection", return_value={"address": "192.168.1.1", "confidence": "confirmed"}), patch(
                "modules.monitoring.ping_host", return_value={"success": True, "average_ms": 2.5}
            ), patch("modules.monitoring.dns_servers", return_value=["192.168.1.1"]), patch(
                "modules.monitoring.bandwidth_counters",
                side_effect=[
                    {"rx_bytes": 0, "tx_bytes": 0, "supported": True},
                    {"rx_bytes": 1000, "tx_bytes": 500, "supported": True},
                ],
            ), patch("modules.monitoring.interfaces", return_value=[{"name": "wlan0", "state": "UP"}]):
                result = monitor_network(
                    duration_seconds=1,
                    interval_seconds=1,
                    database=db,
                    sleep=lambda seconds: None,
                )
            self.assertEqual(result["sample_count"], 2)
            self.assertEqual(db.summary()["counts"]["monitor_samples"], 2)

    def test_backup_restore_and_unsafe_zip_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            (root / "config").mkdir(parents=True)
            (root / "data").mkdir()
            (root / "config" / "settings.json").write_text('{"language":"en"}', encoding="utf-8")
            (root / "data" / "toolkit.db").write_bytes(b"db")
            backup = create_backup(Path(tmp) / "backup.zip", root=root)
            self.assertEqual(backup["file_count"], 2)
            (root / "config" / "settings.json").write_text("changed", encoding="utf-8")
            restored = restore_backup(Path(tmp) / "backup.zip", root=root)
            self.assertEqual(restored["file_count"], 2)
            self.assertIn("en", (root / "config" / "settings.json").read_text())

            unsafe = Path(tmp) / "unsafe.zip"
            with zipfile.ZipFile(unsafe, "w") as archive:
                archive.writestr("backup-manifest.json", json.dumps({"format": "wifi-security-toolkit-backup", "files": []}))
                archive.writestr("../evil.txt", "evil")
            with self.assertRaises(ValidationError):
                restore_backup(unsafe, root=root)

    def test_csv_and_risk_summary(self):
        data = {
            "wifi_security_audit": {
                "audits": [
                    {
                        "ssid": "Home",
                        "findings": [
                            {"severity": "medium", "title": "WPS visible", "recommendation": "Disable WPS"}
                        ],
                    }
                ]
            },
            "wifi_scan": {"networks": [{"ssid": "Home", "bssid": "aa:bb:cc:dd:ee:ff", "channel": 6, "signal_percent": 80, "security": "WPA2 + WPS"}]},
            "connected_devices": {"devices": []},
            "device_inventory": [],
        }
        risk = build_risk_summary(data)
        self.assertEqual(risk["finding_counts"]["medium"], 1)
        data["risk_summary"] = risk
        csv_text = render_csv(data)
        self.assertIn("risk_summary", csv_text)
        self.assertIn("Disable WPS", csv_text)


class CliTests(unittest.TestCase):
    def test_cli_parser_enterprise_flags(self):
        parser = main.build_parser()
        args = parser.parse_args(["--monitor", "--duration", "2", "--interval", "1"])
        self.assertTrue(args.monitor)
        args = parser.parse_args(["--tls-check", "example.com"])
        self.assertEqual(args.tls_check, "example.com")
        args = parser.parse_args(["--cve", "CVE-2026-12345"])
        self.assertEqual(args.cve, "CVE-2026-12345")
        args = parser.parse_args(["--csv-report"])
        self.assertTrue(args.csv_report)

    def test_cli_authorization_refusals(self):
        self.assertEqual(main.main(["--devices"]), 2)
        self.assertEqual(main.main(["--router"]), 2)
        self.assertEqual(main.main(["--monitor", "--monitor-devices"]), 2)


if __name__ == "__main__":
    unittest.main()
