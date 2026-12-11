"""WiFi Credential Security Auditor (defensive, authorized use only).

Safety boundaries enforced here:

- A candidate password list is analyzed **locally only** for strength,
  length, complexity, and common-password risk. List entries are never
  tested against a network and connection attempts are never iterated.
- At most **one** user-provided password may be tested per run, through a
  normal operating-system connection attempt, after explicit authorization
  confirmation and SSID re-entry, subject to a persisted cooldown.
- No brute force, dictionary attack, repeated authentication,
  deauthentication, handshake capture, evil twin, or credential harvesting.
- Passwords and candidate entries are never stored, logged, or reported.
  Reports contain only aggregate/masked metadata and the attempt outcome.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from typing import Any, Callable, Iterable, Optional

from .common import REPORTS_DIR, command_exists, is_termux, run_command
from .core import utc_now
from .password_checker import check_password_strength, password_risk_flags
from .security_audit import audit_network
from .wifi_scanner import WifiNetwork, _split_nmcli_line, scan_wifi

MAX_CANDIDATE_FILE_BYTES = 1_000_000
MAX_CANDIDATE_LINES = 10_000
MIN_COOLDOWN_SECONDS = 60
DEFAULT_COOLDOWN_SECONDS = 300
ATTEMPT_EVENT = "credential_connection_attempt"
CONNECTION_TIMEOUT_SECONDS = 45

Runner = Callable[..., Any]


# ---------------------------------------------------------------------------
# Configuration and rate limiting
# ---------------------------------------------------------------------------

def credential_audit_config(config: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Return normalized credential-audit settings with a cooldown floor."""
    raw = {}
    if isinstance(config, dict):
        section = config.get("credential_audit")
        if isinstance(section, dict):
            raw = section
    try:
        cooldown = int(raw.get("cooldown_seconds", DEFAULT_COOLDOWN_SECONDS))
    except (TypeError, ValueError):
        cooldown = DEFAULT_COOLDOWN_SECONDS
    return {
        # The floor cannot be configured away: repeated authentication
        # attempts must stay rate limited even if settings are edited.
        "cooldown_seconds": max(MIN_COOLDOWN_SECONDS, cooldown),
        "max_attempts_per_run": 1,
    }


def _hash_identifier(value: str) -> str:
    return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()[:16]


def _parse_timestamp(value: Any) -> Optional[datetime]:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def check_rate_limit(
    database: Any,
    config: Optional[dict[str, Any]] = None,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """Check the persisted cooldown using prior attempt events in SQLite.

    Only timestamps/outcomes are read; no password or plain SSID is stored.
    """
    settings = credential_audit_config(config)
    moment = now or datetime.now(timezone.utc)
    last_attempt: Optional[datetime] = None
    if database is not None:
        try:
            for event in database.list_events(limit=200):
                if event.get("name") == ATTEMPT_EVENT:
                    last_attempt = _parse_timestamp(event.get("timestamp_utc"))
                    if last_attempt:
                        break
        except Exception:
            last_attempt = None
    if last_attempt is None:
        return {"allowed": True, "wait_seconds": 0, **settings, "last_attempt_utc": None}
    elapsed = (moment - last_attempt).total_seconds()
    wait = max(0, int(settings["cooldown_seconds"] - elapsed))
    return {
        "allowed": wait == 0,
        "wait_seconds": wait,
        **settings,
        "last_attempt_utc": last_attempt.isoformat(),
    }


def record_attempt(
    database: Any,
    network: dict[str, Any],
    outcome: str,
    platform: str,
    timestamp_utc: Optional[str] = None,
) -> None:
    """Persist attempt timestamp/outcome with hashed identifiers only."""
    if database is None:
        return
    try:
        database.record_event(
            ATTEMPT_EVENT,
            {
                "outcome": outcome,
                "platform": platform,
                "ssid_hash": _hash_identifier(str(network.get("ssid") or "")),
                "bssid_hash": _hash_identifier(str(network.get("bssid") or "")),
            },
            timestamp_utc or utc_now(),
        )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Local candidate analysis (never tested against a network)
# ---------------------------------------------------------------------------

def analyze_single_password(password: str, ssid: Optional[str] = None) -> dict[str, Any]:
    """Analyze one password locally; the result never contains the password."""
    strength = check_password_strength(password)
    flags = password_risk_flags(password, ssid)
    return {
        "score": strength["score"],
        "rating": strength["rating"],
        "length": strength["length"],
        "estimated_entropy_bits": strength["estimated_entropy_bits"],
        "character_classes": flags["character_classes"],
        "character_class_count": flags["character_class_count"],
        "risk_flags": {key: value for key, value in flags.items()
                       if key not in {"character_classes", "character_class_count"}},
        "issue_count": len(strength["issues"]),
        "recommendations": strength["recommendations"],
        "privacy": "Analyzed locally only; the password was not stored, logged, or reported.",
    }


def _read_candidate_lines(path: Path) -> tuple[list[str], dict[str, Any]]:
    size = path.stat().st_size
    truncated_bytes = size > MAX_CANDIDATE_FILE_BYTES
    with path.open("rb") as handle:
        raw = handle.read(MAX_CANDIDATE_FILE_BYTES + 1)
    text = raw[:MAX_CANDIDATE_FILE_BYTES].decode("utf-8", errors="replace")
    lines = [line.rstrip("\r") for line in text.split("\n")]
    lines = [line for line in lines if line != ""]
    truncated_lines = len(lines) > MAX_CANDIDATE_LINES
    return lines[:MAX_CANDIDATE_LINES], {
        "file_size_bytes": size,
        "truncated": bool(truncated_bytes or truncated_lines),
        "max_file_bytes": MAX_CANDIDATE_FILE_BYTES,
        "max_lines": MAX_CANDIDATE_LINES,
    }


def analyze_candidate_passwords(
    source: str | Path | Iterable[str],
    ssid: Optional[str] = None,
) -> dict[str, Any]:
    """Aggregate local analysis of a candidate list.

    The result contains counts/distributions only — never candidate values.
    Entries are analyzed in memory and are never tested against a network.
    """
    meta: dict[str, Any] = {"source": "provided list", "truncated": False}
    if isinstance(source, (str, Path)):
        path = Path(source).expanduser()
        candidates, meta = _read_candidate_lines(path)
        meta["source"] = "candidate file (contents not stored or reported)"
    else:
        candidates = [str(item) for item in source if str(item) != ""][:MAX_CANDIDATE_LINES]
        meta["truncated"] = len(candidates) >= MAX_CANDIDATE_LINES

    ratings: Counter[str] = Counter()
    flag_counts: Counter[str] = Counter()
    class_counts: Counter[int] = Counter()
    lengths: list[int] = []
    scores: list[int] = []
    for candidate in candidates:
        analysis = analyze_single_password(candidate, ssid)
        ratings[analysis["rating"]] += 1
        lengths.append(analysis["length"])
        scores.append(analysis["score"])
        class_counts[analysis["character_class_count"]] += 1
        for flag, active in analysis["risk_flags"].items():
            if active:
                flag_counts[flag] += 1

    total = len(candidates)
    weak = ratings.get("Weak", 0) + ratings.get("Very weak", 0)
    recommendations = []
    if weak:
        recommendations.append(
            "Remove weak candidates; prefer a unique passphrase of 16 or more characters."
        )
    if flag_counts.get("common_password"):
        recommendations.append("Remove common passwords and predictable patterns.")
    if flag_counts.get("ssid_derived"):
        recommendations.append("Do not derive the WiFi password from the network name (SSID).")
    if flag_counts.get("date_or_phone_like"):
        recommendations.append("Avoid dates, years, and phone-number-like passwords.")
    if not recommendations and total:
        recommendations.append("Candidates look reasonable; still choose one unique passphrase and store it safely.")
    if not total:
        recommendations.append("No candidate passwords were found to analyze.")

    return {
        **meta,
        "total_candidates": total,
        "unique_candidates": len(set(candidates)),
        "duplicate_candidates": total - len(set(candidates)),
        "length": {
            "min": min(lengths) if lengths else 0,
            "max": max(lengths) if lengths else 0,
            "average": round(mean(lengths), 1) if lengths else 0,
            "under_8": sum(1 for length in lengths if length < 8),
            "under_16": sum(1 for length in lengths if length < 16),
            "at_least_16": sum(1 for length in lengths if length >= 16),
        },
        "score_average": round(mean(scores), 1) if scores else 0,
        "strength_distribution": dict(sorted(ratings.items())),
        "weak_or_very_weak": weak,
        "risk_flag_counts": dict(sorted(flag_counts.items())),
        "character_class_count_distribution": {
            str(key): value for key, value in sorted(class_counts.items())
        },
        "recommendations": recommendations,
        "privacy": (
            "Candidate passwords were analyzed locally only, were not tested "
            "against any network, and are not stored, logged, or reported."
        ),
    }


# ---------------------------------------------------------------------------
# Network selection helpers
# ---------------------------------------------------------------------------

def list_networks() -> tuple[list[WifiNetwork], list[str]]:
    """Scan nearby networks reusing the existing scanner."""
    return scan_wifi()


def network_summary(network: WifiNetwork | dict[str, Any]) -> dict[str, Any]:
    data = network.to_dict() if isinstance(network, WifiNetwork) else dict(network)
    return {
        "ssid": data.get("ssid"),
        "bssid": data.get("bssid"),
        "channel": data.get("channel"),
        "frequency_mhz": data.get("frequency_mhz"),
        "signal_dbm": data.get("signal_dbm"),
        "signal_percent": data.get("signal_percent"),
        "encryption": data.get("security"),
        "source": data.get("source"),
    }


def _is_open(network: dict[str, Any]) -> bool:
    return str(network.get("encryption") or network.get("security") or "").strip().lower() in {
        "", "open", "none", "--",
    }


def _is_hidden(network: dict[str, Any]) -> bool:
    return str(network.get("ssid") or "").strip() in {"", "<hidden>"}


def current_connection(
    runner: Optional[Runner] = None,
    platform: Optional[str] = None,
) -> dict[str, Any]:
    """Return the currently connected SSID/BSSID where the OS exposes it."""
    run = runner or (lambda command, timeout=15, input_text=None: run_command(command, timeout=timeout))
    termux = is_termux() if platform is None else platform == "termux"
    if termux:
        if not command_exists("termux-wifi-connectioninfo") and runner is None:
            return {}
        result = run(["termux-wifi-connectioninfo"], timeout=15)
        if getattr(result, "ok", False):
            try:
                data = json.loads(result.stdout)
            except (json.JSONDecodeError, TypeError):
                return {}
            if isinstance(data, dict) and data.get("ssid"):
                return {"ssid": data.get("ssid"), "bssid": data.get("bssid")}
        return {}
    if not command_exists("nmcli") and runner is None:
        return {}
    result = run(
        ["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID", "dev", "wifi"],
        timeout=15,
    )
    for line in str(getattr(result, "stdout", "")).splitlines():
        fields = _split_nmcli_line(line)
        if len(fields) >= 3 and fields[0].lower() == "yes":
            return {"ssid": fields[1], "bssid": fields[2]}
    return {}


def _already_connected(network: dict[str, Any], current: dict[str, Any]) -> bool:
    if not current:
        return False
    bssid = str(network.get("bssid") or "").lower()
    current_bssid = str(current.get("bssid") or "").lower()
    if bssid and bssid != "unknown" and current_bssid:
        return bssid == current_bssid
    return bool(network.get("ssid")) and network.get("ssid") == current.get("ssid")


# ---------------------------------------------------------------------------
# Single authorized connection attempt
# ---------------------------------------------------------------------------

def _sanitize(text: str, password: str) -> str:
    cleaned = (text or "").replace(password, "[REDACTED]") if password else (text or "")
    return cleaned.strip()[:500]


def _default_runner(command: list[str], timeout: int = CONNECTION_TIMEOUT_SECONDS,
                    input_text: Optional[str] = None) -> Any:
    """Run nmcli feeding the secret via stdin, never via process arguments."""
    from .common import CommandResult

    try:
        completed = subprocess.run(
            command,
            input=input_text,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return CommandResult(command, completed.returncode, completed.stdout, completed.stderr)
    except FileNotFoundError:
        return CommandResult(command, 127, "", f"Command not found: {command[0]}")
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return CommandResult(command, 124, stdout, stderr or f"Timed out after {timeout} seconds")
    except OSError as exc:
        return CommandResult(command, 1, "", str(exc))


def attempt_single_connection(
    network: WifiNetwork | dict[str, Any],
    password: str,
    *,
    authorized: bool,
    ssid_retyped: str,
    database: Any = None,
    config: Optional[dict[str, Any]] = None,
    platform: Optional[str] = None,
    runner: Optional[Runner] = None,
    now: Optional[datetime] = None,
    current: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Make at most one normal connection attempt with one password.

    Returns a result dict with ``status`` one of: ``success``, ``failure``,
    ``unsupported``, ``already_connected``, ``refused``, ``rate_limited``,
    or ``error``. The password is never included in the result.
    """
    summary = network_summary(network)
    platform_name = platform or ("termux" if is_termux() else "linux")
    base = {"network": summary, "platform": platform_name, "attempts_made": 0,
            "timestamp_utc": (now or datetime.now(timezone.utc)).isoformat()}

    if _is_hidden(summary):
        return {**base, "status": "refused",
                "message": "Hidden/empty SSID networks cannot be tested. Select a visible network you own."}
    if _is_open(summary):
        return {**base, "status": "refused",
                "message": "This is an open network; no password is required. Enable WPA3/WPA2-AES instead."}
    if not authorized or ssid_retyped != summary["ssid"]:
        return {**base, "status": "refused",
                "message": "Authorization confirmation and exact SSID re-entry are required. No attempt was made."}
    if not password:
        return {**base, "status": "refused", "message": "Empty password. No attempt was made."}

    rate = check_rate_limit(database, config, now=now)
    if not rate["allowed"]:
        return {**base, "status": "rate_limited", "rate_limit": rate,
                "message": f"Cooldown active. Wait {rate['wait_seconds']} seconds before another single attempt."}

    connected = current if current is not None else current_connection(runner=runner, platform=platform_name)
    if _already_connected(summary, connected):
        return {**base, "status": "already_connected",
                "message": "Already connected to the selected network; no attempt was made and the password was not re-verified."}

    if platform_name == "termux":
        return {**base, "status": "unsupported",
                "message": (
                    "[NOT SUPPORTED ON THIS PLATFORM] Android/Termux does not allow "
                    "programmatic WiFi connection attempts. Verify the password manually "
                    "in Android Settings > Wi-Fi, or check that the currently connected "
                    "SSID matches the selected network. No attempt was made."
                )}

    run = runner or _default_runner
    if runner is None and not command_exists("nmcli"):
        return {**base, "status": "unsupported",
                "message": "[NOT SUPPORTED ON THIS PLATFORM] nmcli (NetworkManager) is not available for a normal connection attempt."}

    target = summary["bssid"] if str(summary.get("bssid") or "").lower() not in {"", "unknown"} else summary["ssid"]
    # --ask makes nmcli prompt for the secret; it is fed via stdin so the
    # password never appears in process arguments, logs, or reports.
    command = ["nmcli", "--ask", "dev", "wifi", "connect", str(target)]
    started = base["timestamp_utc"]
    try:
        result = run(command, timeout=CONNECTION_TIMEOUT_SECONDS, input_text=password + "\n")
    except Exception as exc:  # Runner/OS failure: one attempt, safe error.
        record_attempt(database, summary, "error", platform_name, started)
        return {**base, "status": "error", "attempts_made": 1,
                "message": f"Connection attempt could not be completed: {_sanitize(str(exc), password)}"}

    output = _sanitize(f"{getattr(result, 'stdout', '')} {getattr(result, 'stderr', '')}", password)
    if getattr(result, "ok", False):
        record_attempt(database, summary, "success", platform_name, started)
        return {**base, "status": "success", "attempts_made": 1,
                "message": "Connection succeeded. The password is correct for the selected network. "
                           "NetworkManager may have saved a normal connection profile; forget it in system settings if you do not want it stored."}
    record_attempt(database, summary, "failure", platform_name, started)
    lowered = output.lower()
    if "secrets were required" in lowered or "authentication" in lowered or "802-11-wireless-security" in lowered:
        reason = "Authentication failed; the password was not accepted."
    elif "timed out" in lowered or getattr(result, "returncode", None) == 124:
        reason = "Connection attempt timed out."
    elif "not found" in lowered or "no network" in lowered:
        reason = "Selected network was not found or went out of range."
    else:
        reason = "Connection attempt failed."
    return {**base, "status": "failure", "attempts_made": 1,
            "message": reason + " Only one attempt was made; no further passwords will be tried.",
            "detail": output}


# ---------------------------------------------------------------------------
# Reporting (aggregate metadata only, no secrets)
# ---------------------------------------------------------------------------

def build_credential_report(
    network: WifiNetwork | dict[str, Any],
    *,
    candidate_analysis: Optional[dict[str, Any]] = None,
    single_analysis: Optional[dict[str, Any]] = None,
    attempt_result: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    summary = network_summary(network)
    audit = None
    if isinstance(network, WifiNetwork):
        audit = audit_network(network)
    recommendations = [
        "Use WPA3-Personal, or WPA2/WPA3 transition only when older devices require it.",
        "Use a unique WiFi passphrase of at least 16 characters; do not reuse other passwords.",
        "Disable WPS PIN mode and keep router firmware updated.",
        "Change the router administrator password separately from the WiFi password.",
    ]
    if candidate_analysis:
        recommendations.extend(candidate_analysis.get("recommendations", []))
    if attempt_result and attempt_result.get("status") == "failure":
        recommendations.append(
            "Confirm the password from the router label/admin page or a trusted password manager; do not guess repeatedly."
        )
    return {
        "report_type": "wifi_credential_security_audit",
        "generated_utc": utc_now(),
        "network": summary,
        "network_audit": audit,
        "candidate_analysis": candidate_analysis,
        "single_password_analysis": (
            {key: single_analysis[key] for key in
             ("score", "rating", "length", "estimated_entropy_bits",
              "character_class_count", "risk_flags", "issue_count")
             if key in single_analysis}
            if single_analysis else None
        ),
        "connection_attempt": (
            {key: attempt_result.get(key) for key in
             ("status", "attempts_made", "timestamp_utc", "platform", "message")}
            if attempt_result else None
        ),
        "recommendations": list(dict.fromkeys(recommendations)),
        "safety": (
            "Candidate passwords were analyzed locally only and never tested "
            "against a network. At most one authorized connection attempt is "
            "made per run, subject to a persisted cooldown. No password or "
            "candidate value is stored, logged, or included in this report."
        ),
    }


def _report_markdown(report: dict[str, Any]) -> str:
    network = report["network"]
    lines = [
        "# WiFi Credential Security Audit",
        "",
        f"Generated (UTC): {report['generated_utc']}",
        "",
        "## Selected network",
        "",
        f"- SSID: {network.get('ssid')}",
        f"- BSSID: {network.get('bssid')}",
        f"- Channel: {network.get('channel')}",
        f"- Signal: {network.get('signal_dbm')} dBm / {network.get('signal_percent')}%",
        f"- Encryption: {network.get('encryption')}",
    ]
    if report.get("network_audit"):
        audit = report["network_audit"]
        lines += ["", f"Network security score: {audit['score']}/100 ({audit['rating']})"]
        for finding in audit["findings"]:
            lines.append(f"- [{finding['severity']}] {finding['title']}: {finding['recommendation']}")
    candidate = report.get("candidate_analysis")
    if candidate:
        lines += [
            "",
            "## Candidate password analysis (local only, aggregate)",
            "",
            f"- Total candidates: {candidate['total_candidates']}",
            f"- Unique candidates: {candidate['unique_candidates']}",
            f"- Length min/max/average: {candidate['length']['min']}/"
            f"{candidate['length']['max']}/{candidate['length']['average']}",
            f"- Weak or very weak: {candidate['weak_or_very_weak']}",
            f"- Strength distribution: {candidate['strength_distribution']}",
            f"- Risk flag counts: {candidate['risk_flag_counts']}",
        ]
    single = report.get("single_password_analysis")
    if single:
        lines += [
            "",
            "## Single password analysis (metadata only)",
            "",
            f"- Score: {single['score']}/100 ({single['rating']})",
            f"- Length: {single['length']} characters",
            f"- Risk flags: {single['risk_flags']}",
        ]
    attempt = report.get("connection_attempt")
    if attempt:
        lines += [
            "",
            "## Authorized connection attempt",
            "",
            f"- Status: {attempt['status']}",
            f"- Attempts made: {attempt['attempts_made']}",
            f"- Timestamp (UTC): {attempt['timestamp_utc']}",
            f"- Platform: {attempt['platform']}",
            f"- Result: {attempt['message']}",
        ]
    lines += ["", "## Recommendations", ""]
    lines += [f"- {item}" for item in report["recommendations"]]
    lines += ["", "## Safety", "", report["safety"], ""]
    return "\n".join(lines)


def generate_credential_report(
    network: WifiNetwork | dict[str, Any],
    *,
    candidate_analysis: Optional[dict[str, Any]] = None,
    single_analysis: Optional[dict[str, Any]] = None,
    attempt_result: Optional[dict[str, Any]] = None,
    reports_dir: Path = REPORTS_DIR,
) -> tuple[Path, Path, dict[str, Any]]:
    """Write Markdown + JSON credential-audit reports without any secrets."""
    report = build_credential_report(
        network,
        candidate_analysis=candidate_analysis,
        single_analysis=single_analysis,
        attempt_result=attempt_result,
    )
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    markdown_path = reports_dir / f"credential_audit_{stamp}.md"
    json_path = reports_dir / f"credential_audit_{stamp}.json"
    markdown_path.write_text(_report_markdown(report), encoding="utf-8")
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return markdown_path, json_path, report
