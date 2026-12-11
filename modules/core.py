"""Enterprise core: configuration, logging, events, modules, validation."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from .common import CONFIG_DIR, PROJECT_ROOT, command_exists, detect_platform, is_termux


VERSION = "2.1.1"
DATA_DIR = PROJECT_ROOT / "data"
LOG_DIR = PROJECT_ROOT / "logs"
BACKUP_DIR = PROJECT_ROOT / "backups"
SETTINGS_PATH = CONFIG_DIR / "settings.json"
AUDIT_LOG_PATH = LOG_DIR / "audit.log"

DEFAULT_SETTINGS: dict[str, Any] = {
    "authorized_use_only": True,
    "language": "en",
    "device_discovery_max_hosts": 254,
    "report_directory": "reports",
    "database_path": "data/toolkit.db",
    "log_level": "INFO",
    "monitor_interval_seconds": 5,
    "monitor_duration_seconds": 60,
    "credential_audit": {"cooldown_seconds": 300, "max_attempts_per_run": 1},
    "notes": "No passwords, tokens, or credentials should be stored in this file.",
}

SECRET_KEY_NAMES = {"password", "token", "secret", "api_key", "apikey", "credential"}


class ToolkitError(RuntimeError):
    """User-facing toolkit error."""


class ValidationError(ToolkitError):
    """Invalid user input or unsafe scope."""


class UnsupportedPlatformError(ToolkitError):
    """Feature is not supported on the current platform."""

    def __str__(self) -> str:
        return f"[NOT SUPPORTED ON THIS PLATFORM] {super().__str__()}"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_directories() -> None:
    for directory in (CONFIG_DIR, DATA_DIR, LOG_DIR, BACKUP_DIR, PROJECT_ROOT / "reports"):
        directory.mkdir(parents=True, exist_ok=True)


class ConfigManager:
    """JSON configuration with safe defaults and secret redaction."""

    def __init__(self, path: Path = SETTINGS_PATH):
        self.path = path
        self._data = dict(DEFAULT_SETTINGS)
        self.load()

    def load(self) -> dict[str, Any]:
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                self._data.update(loaded)
                # English-only interface: normalize any legacy value.
                self._data["language"] = "en"
        except (OSError, json.JSONDecodeError):
            pass
        return self.all()

    def all(self) -> dict[str, Any]:
        return dict(self._data)

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def set(self, key: str, value: Any, save: bool = True) -> None:
        if any(secret in key.lower() for secret in SECRET_KEY_NAMES):
            raise ValidationError("Secrets must not be stored in configuration")
        if key == "language":
            value = "en"
        self._data[key] = value
        if save:
            self.save()

    def save(self) -> Path:
        ensure_directories()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(self._data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return self.path

    def database_path(self) -> Path:
        raw = Path(str(self.get("database_path", "data/toolkit.db")))
        return raw if raw.is_absolute() else PROJECT_ROOT / raw


def redact(value: Any) -> Any:
    """Recursively redact secret-looking values before logging/reporting."""
    if isinstance(value, dict):
        return {
            key: ("[REDACTED]" if any(s in str(key).lower() for s in SECRET_KEY_NAMES) else redact(item))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


class AuditLogger:
    """File audit logger that never logs secret values."""

    def __init__(self, path: Path = AUDIT_LOG_PATH, level: str = "INFO"):
        ensure_directories()
        self.path = path
        self.logger = logging.getLogger("wifi_security_toolkit")
        self.logger.setLevel(getattr(logging, level.upper(), logging.INFO))
        self.logger.propagate = False
        if not any(
            isinstance(handler, logging.FileHandler)
            and Path(handler.baseFilename) == path.resolve()
            for handler in self.logger.handlers
        ):
            handler = logging.FileHandler(path, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            self.logger.addHandler(handler)

    def event(self, action: str, details: Optional[dict[str, Any]] = None, level: int = logging.INFO) -> None:
        payload = json.dumps(redact(details or {}), ensure_ascii=False, sort_keys=True)
        self.logger.log(level, "%s %s", action, payload)

    def info(self, action: str, details: Optional[dict[str, Any]] = None) -> None:
        self.event(action, details, logging.INFO)

    def warning(self, action: str, details: Optional[dict[str, Any]] = None) -> None:
        self.event(action, details, logging.WARNING)

    def error(self, action: str, details: Optional[dict[str, Any]] = None) -> None:
        self.event(action, details, logging.ERROR)


@dataclass
class Event:
    name: str
    timestamp_utc: str
    details: dict[str, Any] = field(default_factory=dict)


class EventManager:
    """Small synchronous event bus with optional audit/database sinks."""

    def __init__(self, audit_logger: Optional[AuditLogger] = None, database: Any = None):
        self._handlers: dict[str, list[Callable[[Event], None]]] = {}
        self.audit_logger = audit_logger
        self.database = database
        self.history: list[Event] = []

    def subscribe(self, name: str, handler: Callable[[Event], None]) -> None:
        self._handlers.setdefault(name, []).append(handler)

    def emit(self, name: str, details: Optional[dict[str, Any]] = None) -> Event:
        event = Event(name=name, timestamp_utc=utc_now(), details=redact(details or {}))
        self.history.append(event)
        if self.audit_logger:
            self.audit_logger.info(f"event:{name}", event.details)
        if self.database is not None:
            try:
                self.database.record_event(name, event.details, event.timestamp_utc)
            except Exception:
                pass
        for handler in self._handlers.get(name, []):
            handler(event)
        return event


@dataclass
class ModuleSpec:
    """Common interface for enterprise modules."""

    name: str
    description: str
    handler: Callable[..., Any]
    requires_authorization: bool = False
    platforms: tuple[str, ...] = ("termux", "kali", "ubuntu", "debian", "linux")

    def supported(self, platform_key: Optional[str] = None) -> bool:
        return (platform_key or platform_key_name()) in self.platforms


class ModuleManager:
    def __init__(self):
        self._modules: dict[str, ModuleSpec] = {}

    def register(self, spec: ModuleSpec) -> None:
        self._modules[spec.name] = spec

    def get(self, name: str) -> ModuleSpec:
        try:
            return self._modules[name]
        except KeyError as exc:
            raise ToolkitError(f"Unknown module: {name}") from exc

    def list_modules(self) -> list[dict[str, Any]]:
        return [
            {
                "name": spec.name,
                "description": spec.description,
                "requires_authorization": spec.requires_authorization,
                "supported": spec.supported(),
                "platforms": list(spec.platforms),
            }
            for spec in sorted(self._modules.values(), key=lambda item: item.name)
        ]

    def run(self, name: str, authorized: bool = False, **kwargs: Any) -> Any:
        spec = self.get(name)
        if not spec.supported():
            raise UnsupportedPlatformError(f"Module {name} is unavailable here")
        if spec.requires_authorization and not authorized:
            raise ValidationError(f"Module {name} requires explicit authorization")
        return spec.handler(**kwargs)


def platform_key_name() -> str:
    if is_termux():
        return "termux"
    distro = str(detect_platform().get("distribution_id") or "").lower()
    return distro if distro in {"kali", "ubuntu", "debian"} else "linux"


def dependency_report() -> dict[str, Any]:
    commands = [
        "python3", "ping", "ip", "nmcli", "iw", "iwlist", "dig", "nslookup",
        "ufw", "nft", "iptables", "firewall-cmd", "termux-wifi-scaninfo",
        "termux-wifi-connectioninfo",
    ]
    packages: dict[str, bool] = {}
    for package in ("rich", "qrcode"):
        try:
            __import__(package)
            packages[package] = True
        except Exception:
            packages[package] = False
    return {
        "platform": detect_platform(),
        "platform_key": platform_key_name(),
        "commands": {name: command_exists(name) for name in commands},
        "python_packages": packages,
        "nvd_api_key_configured": bool(os.environ.get("NVD_API_KEY")),
        "note": "API key value is never displayed, stored, or logged.",
    }


def validate_hostname(value: str) -> str:
    host = value.strip().rstrip(".")
    if not host or len(host) > 253:
        raise ValidationError("Hostname is empty or too long")
    if "://" in host or "/" in host or any(char.isspace() for char in host):
        raise ValidationError("Enter a hostname only, without scheme, path, or spaces")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in labels):
        raise ValidationError("Invalid hostname")
    return host.lower()


def validate_ip(value: str, private_only: bool = False) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address: {value}") from exc
    if private_only and not (address.is_private or address.is_loopback or address.is_link_local):
        raise ValidationError("Active local-network checks are limited to private/local IP addresses")
    return str(address)


def validate_private_scope(value: str) -> str:
    return validate_ip(value, private_only=True)


def validate_port(value: int) -> int:
    if not 1 <= int(value) <= 65535:
        raise ValidationError("Port must be between 1 and 65535")
    return int(value)


def resolve_host(host: str) -> list[str]:
    host = validate_hostname(host)
    try:
        return sorted({item[4][0] for item in socket.getaddrinfo(host, None)})
    except OSError as exc:
        raise ToolkitError(f"DNS resolution failed for {host}: {exc}") from exc


def require_authorization(authorized: bool, action: str) -> None:
    if not authorized:
        raise ValidationError(f"Explicit authorization is required to {action}")


class CoreEngine:
    """Coordinates configuration, logging, events, database, and modules."""

    def __init__(self, config: Optional[ConfigManager] = None, database: Any = None):
        ensure_directories()
        self.config = config or ConfigManager()
        self.logger = AuditLogger(level=str(self.config.get("log_level", "INFO")))
        self.database = database
        self.events = EventManager(self.logger, database)
        self.modules = ModuleManager()

    def status(self) -> dict[str, Any]:
        return {
            "version": VERSION,
            "platform": detect_platform(),
            "platform_key": platform_key_name(),
            "config_path": str(self.config.path),
            "database_path": str(self.config.database_path()),
            "audit_log_path": str(AUDIT_LOG_PATH),
            "modules": self.modules.list_modules(),
            "dependencies": dependency_report(),
        }
