"""Tests for the WiFi Credential Security Auditor safety boundaries."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from modules.common import CommandResult
from modules.credential_auditor import (
    MAX_CANDIDATE_LINES,
    analyze_candidate_passwords,
    analyze_single_password,
    attempt_single_connection,
    check_rate_limit,
    credential_audit_config,
    generate_credential_report,
)
from modules.database import ToolkitDatabase
from modules.wifi_scanner import WifiNetwork


def make_network(**overrides):
    data = dict(
        ssid="HomeNet",
        bssid="aa:bb:cc:dd:ee:ff",
        channel=6,
        frequency_mhz=2437,
        signal_dbm=-50,
        signal_percent=80,
        security="WPA2 + AES/CCMP",
        source="test",
    )
    data.update(overrides)
    return WifiNetwork(**data)


class FakeRunner:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def __call__(self, command, timeout=45, input_text=None):
        self.calls.append((list(command), timeout, input_text))
        return self.result


class CandidateAnalysisTests(unittest.TestCase):
    def test_aggregate_analysis_has_no_candidate_values(self):
        candidates = ["Password123!", "HomeNet12345", "correct-horse-battery-staple-42!", "Password123!"]
        result = analyze_candidate_passwords(candidates, ssid="HomeNet")
        self.assertEqual(result["total_candidates"], 4)
        self.assertEqual(result["unique_candidates"], 3)
        self.assertEqual(result["duplicate_candidates"], 1)
        self.assertGreaterEqual(result["risk_flag_counts"].get("common_password", 0), 2)
        self.assertGreaterEqual(result["risk_flag_counts"].get("ssid_derived", 0), 1)
        serialized = json.dumps(result)
        for candidate in candidates:
            self.assertNotIn(candidate, serialized)

    def test_single_password_flags(self):
        result = analyze_single_password("HomeNet2024", ssid="HomeNet")
        self.assertTrue(result["risk_flags"]["ssid_derived"])
        self.assertTrue(result["risk_flags"]["date_or_phone_like"])
        self.assertNotIn("HomeNet2024", json.dumps(result))

    def test_candidate_file_caps_and_encoding(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidates.txt"
            path.write_bytes(b"abc\xffdef\n" + b"x" * 20 + b"\n" * 3)
            result = analyze_candidate_passwords(path)
            self.assertEqual(result["total_candidates"], 2)
            big = Path(tmp) / "big.txt"
            big.write_text("\n".join(f"candidate-{i}-long-enough" for i in range(MAX_CANDIDATE_LINES + 5)))
            capped = analyze_candidate_passwords(big)
            self.assertEqual(capped["total_candidates"], MAX_CANDIDATE_LINES)
            self.assertTrue(capped["truncated"])


class AttemptSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = ToolkitDatabase(Path(self.tmp.name) / "toolkit.db")
        self.now = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)

    def tearDown(self):
        self.tmp.cleanup()

    def attempt(self, runner, **overrides):
        kwargs = dict(
            authorized=True,
            ssid_retyped="HomeNet",
            database=self.db,
            platform="linux",
            runner=runner,
            now=self.now,
            current={},
        )
        kwargs.update(overrides)
        return attempt_single_connection(make_network(), "SecretPassphrase-42!", **kwargs)

    def test_authorization_refusal_makes_no_attempt(self):
        runner = FakeRunner(CommandResult([], 0, "", ""))
        result = self.attempt(runner, authorized=False)
        self.assertEqual(result["status"], "refused")
        self.assertEqual(runner.calls, [])
        result = self.attempt(runner, ssid_retyped="WrongSSID")
        self.assertEqual(result["status"], "refused")
        self.assertEqual(runner.calls, [])

    def test_open_and_hidden_networks_refused(self):
        runner = FakeRunner(CommandResult([], 0, "", ""))
        result = attempt_single_connection(
            make_network(security="Open"), "whatever-long-pass",
            authorized=True, ssid_retyped="HomeNet", database=self.db,
            platform="linux", runner=runner, now=self.now, current={},
        )
        self.assertEqual(result["status"], "refused")
        result = attempt_single_connection(
            make_network(ssid="<hidden>"), "whatever-long-pass",
            authorized=True, ssid_retyped="<hidden>", database=self.db,
            platform="linux", runner=runner, now=self.now, current={},
        )
        self.assertEqual(result["status"], "refused")
        self.assertEqual(runner.calls, [])

    def test_one_attempt_only_and_password_not_in_args(self):
        runner = FakeRunner(CommandResult([], 0, "successfully activated", ""))
        result = self.attempt(runner)
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["attempts_made"], 1)
        self.assertEqual(len(runner.calls), 1)
        command, _timeout, input_text = runner.calls[0]
        self.assertNotIn("SecretPassphrase-42!", " ".join(command))
        self.assertEqual(input_text, "SecretPassphrase-42!\n")
        self.assertNotIn("SecretPassphrase-42!", json.dumps(result))

    def test_failure_parsing_and_sanitization(self):
        runner = FakeRunner(CommandResult(
            [], 4, "", "Error: Secrets were required, but not provided. SecretPassphrase-42!"
        ))
        result = self.attempt(runner)
        self.assertEqual(result["status"], "failure")
        self.assertIn("Authentication failed", result["message"])
        self.assertNotIn("SecretPassphrase-42!", json.dumps(result))

    def test_rate_limit_cooldown_floor_and_persistence(self):
        self.assertEqual(
            credential_audit_config({"credential_audit": {"cooldown_seconds": 5}})["cooldown_seconds"],
            60,
        )
        runner = FakeRunner(CommandResult([], 0, "successfully activated", ""))
        self.assertEqual(self.attempt(runner)["status"], "success")
        # Immediate second run is blocked by the persisted cooldown.
        blocked_runner = FakeRunner(CommandResult([], 0, "successfully activated", ""))
        blocked = self.attempt(blocked_runner)
        self.assertEqual(blocked["status"], "rate_limited")
        self.assertEqual(blocked_runner.calls, [])
        later = check_rate_limit(self.db, now=self.now + timedelta(seconds=301))
        self.assertTrue(later["allowed"])
        # Stored event contains hashes only, no password/plain SSID.
        events = [e for e in self.db.list_events() if e["name"] == "credential_connection_attempt"]
        self.assertEqual(len(events), 1)
        self.assertNotIn("HomeNet", json.dumps(events))
        self.assertNotIn("SecretPassphrase", json.dumps(events))

    def test_termux_unsupported_no_attempt(self):
        runner = FakeRunner(CommandResult([], 0, "", ""))
        result = self.attempt(runner, platform="termux")
        self.assertEqual(result["status"], "unsupported")
        self.assertIn("[NOT SUPPORTED ON THIS PLATFORM]", result["message"])
        self.assertEqual(runner.calls, [])

    def test_already_connected_no_attempt(self):
        runner = FakeRunner(CommandResult([], 0, "", ""))
        result = self.attempt(
            runner, current={"ssid": "HomeNet", "bssid": "aa:bb:cc:dd:ee:ff"}
        )
        self.assertEqual(result["status"], "already_connected")
        self.assertEqual(runner.calls, [])


class ReportAndIntegrationTests(unittest.TestCase):
    def test_report_contains_no_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidates = ["Password123!", "unique-long-passphrase-99!"]
            analysis = analyze_candidate_passwords(candidates, ssid="HomeNet")
            md_path, json_path, report = generate_credential_report(
                make_network(),
                candidate_analysis=analysis,
                single_analysis=analyze_single_password("unique-long-passphrase-99!", "HomeNet"),
                attempt_result={"status": "unsupported", "attempts_made": 0,
                                "timestamp_utc": "2026-12-11T12:00:00+00:00",
                                "platform": "termux", "message": "unsupported"},
                reports_dir=Path(tmp),
            )
            for path in (md_path, json_path):
                text = path.read_text(encoding="utf-8")
                for secret in candidates:
                    self.assertNotIn(secret, text)
            self.assertEqual(report["connection_attempt"]["status"], "unsupported")

    def test_cli_and_menu_include_module(self):
        import main

        help_text = main.build_parser().format_help()
        self.assertIn("--credential-audit", help_text)
        self.assertIn("--candidate-file", help_text)
        self.assertIn("26", main.ACTIONS)
        # Password must never be accepted as a CLI argument.
        self.assertNotIn("--password ", help_text.replace("--password-check", ""))


if __name__ == "__main__":
    unittest.main()
