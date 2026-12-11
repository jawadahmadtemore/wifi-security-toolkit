"""Shared platform, command, and display helpers.

Only Python's standard library is used so the toolkit remains easy to install
in Termux and on Debian-based Linux systems.
"""

from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence


PROJECT_ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = PROJECT_ROOT / "reports"
CONFIG_DIR = PROJECT_ROOT / "config"


class Colors:
    """ANSI colors, automatically disabled for non-terminal output."""

    enabled = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    RESET = "\033[0m" if enabled else ""
    BOLD = "\033[1m" if enabled else ""
    RED = "\033[91m" if enabled else ""
    GREEN = "\033[92m" if enabled else ""
    YELLOW = "\033[93m" if enabled else ""
    BLUE = "\033[94m" if enabled else ""
    CYAN = "\033[96m" if enabled else ""
    MAGENTA = "\033[95m" if enabled else ""


@dataclass
class CommandResult:
    command: list[str]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_termux() -> bool:
    """Return True when running inside Android Termux."""
    prefix = os.environ.get("PREFIX", "")
    return "com.termux" in prefix or Path("/data/data/com.termux/files/usr").exists()


def os_release() -> dict[str, str]:
    """Read /etc/os-release when available."""
    result: dict[str, str] = {}
    path = Path("/etc/os-release")
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                result[key.strip()] = value.strip().strip('"')
    except OSError:
        pass
    return result


def detect_platform() -> dict[str, Any]:
    """Detect Termux, Kali, Ubuntu, Debian, or another Linux environment."""
    release = os_release()
    distro_id = release.get("ID", "").lower()
    distro_name = release.get("PRETTY_NAME") or release.get("NAME") or platform.system()

    if is_termux():
        environment = "Android Termux"
    elif distro_id == "kali":
        environment = "Kali Linux"
    elif distro_id == "ubuntu":
        environment = "Ubuntu Linux"
    elif distro_id == "debian":
        environment = "Debian Linux"
    elif platform.system() == "Linux":
        environment = f"Linux ({distro_name})"
    else:
        environment = platform.system() or "Unknown"

    return {
        "environment": environment,
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "distribution_id": distro_id or None,
        "distribution": distro_name,
        "is_termux": is_termux(),
        "hostname": socket.gethostname(),
    }


def command_exists(name: str) -> bool:
    return shutil.which(name) is not None


def dependency_status(names: Iterable[str]) -> dict[str, bool]:
    return {name: command_exists(name) for name in names}


def run_command(
    command: Sequence[str],
    timeout: int = 20,
    check: bool = False,
) -> CommandResult:
    """Run a command without a shell and return captured output.

    Missing commands and timeouts are converted into a CommandResult instead
    of crashing the menu.
    """
    cmd = [str(part) for part in command]
    try:
        completed = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        result = CommandResult(cmd, completed.returncode, completed.stdout, completed.stderr)
    except FileNotFoundError:
        result = CommandResult(cmd, 127, "", f"Command not found: {cmd[0]}")
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        result = CommandResult(cmd, 124, stdout, stderr or f"Timed out after {timeout} seconds")
    except OSError as exc:
        result = CommandResult(cmd, 1, "", str(exc))

    if check and not result.ok:
        raise RuntimeError(result.stderr.strip() or f"Command failed: {' '.join(cmd)}")
    return result


def print_heading(title: str) -> None:
    print(f"\n{Colors.CYAN}{Colors.BOLD}{'=' * 68}{Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}{title.center(68)}{Colors.RESET}")
    print(f"{Colors.CYAN}{Colors.BOLD}{'=' * 68}{Colors.RESET}")


def print_key_values(data: dict[str, Any], indent: str = "") -> None:
    for key, value in data.items():
        label = str(key).replace("_", " ").title()
        if isinstance(value, dict):
            print(f"{indent}{Colors.BOLD}{label}:{Colors.RESET}")
            print_key_values(value, indent + "  ")
        elif isinstance(value, (list, tuple)):
            rendered = ", ".join(str(item) for item in value) if value else "None"
            print(f"{indent}{Colors.BOLD}{label}:{Colors.RESET} {rendered}")
        else:
            print(f"{indent}{Colors.BOLD}{label}:{Colors.RESET} {value}")


def ask_yes_no(question: str, default: bool = False) -> bool:
    suffix = "[Y/n]" if default else "[y/N]"
    try:
        answer = input(f"{question} {suffix}: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if not answer:
        return default
    return answer in {"y", "yes", "هو", "بلي", "بلی"}


def pause() -> None:
    try:
        input(f"\n{Colors.YELLOW}Press Enter to return to the menu...{Colors.RESET}")
    except (EOFError, KeyboardInterrupt):
        print()


def safe_int(value: Any) -> Optional[int]:
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None
