"""Safe backup/restore for configuration, database, reports, and logs."""

from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from .common import PROJECT_ROOT
from .core import BACKUP_DIR, ValidationError, ensure_directories, utc_now


BACKUP_SOURCES = ("config", "data", "reports", "logs")
EXCLUDED_NAMES = {".env", "credentials.json", "secrets.json"}
EXCLUDED_SUFFIXES = {".key", ".pem", ".p12", ".pfx"}


def _is_secret_path(path: Path) -> bool:
    lower = path.name.lower()
    return lower in EXCLUDED_NAMES or path.suffix.lower() in EXCLUDED_SUFFIXES or "token" in lower or "secret" in lower


def _iter_backup_files(root: Path = PROJECT_ROOT) -> Iterable[Path]:
    for source in BACKUP_SOURCES:
        directory = root / source
        if not directory.exists():
            continue
        for path in sorted(directory.rglob("*")):
            if path.is_file() and not _is_secret_path(path):
                yield path


def create_backup(output_path: Path | None = None, root: Path = PROJECT_ROOT) -> dict[str, Any]:
    ensure_directories()
    if output_path is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = BACKUP_DIR / f"wifi_security_toolkit_backup_{timestamp}.zip"
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    files = list(_iter_backup_files(root))
    manifest_files = []
    with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            relative = path.relative_to(root).as_posix()
            data = path.read_bytes()
            manifest_files.append(
                {"path": relative, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            )
            archive.writestr(relative, data)
        manifest = {
            "format": "wifi-security-toolkit-backup",
            "version": "2.1.0",
            "created_at_utc": utc_now(),
            "files": manifest_files,
            "excludes": "Secrets, tokens, private keys, source code, and virtual environments are excluded.",
        }
        archive.writestr("backup-manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False))
    return {
        "backup_path": str(output_path),
        "file_count": len(manifest_files),
        "size_bytes": output_path.stat().st_size,
        "manifest": manifest,
    }


def _safe_member_path(member: str, root: Path) -> Path:
    if not member or member.endswith("/"):
        raise ValidationError("Invalid backup member")
    path = Path(member)
    if path.is_absolute() or ".." in path.parts:
        raise ValidationError(f"Unsafe backup path rejected: {member}")
    if path.parts[0] not in BACKUP_SOURCES:
        raise ValidationError(f"Backup path outside allowed directories rejected: {member}")
    if _is_secret_path(path):
        raise ValidationError(f"Secret-looking backup path rejected: {member}")
    destination = (root / path).resolve()
    allowed_roots = [(root / source).resolve() for source in BACKUP_SOURCES]
    if not any(destination == allowed or allowed in destination.parents for allowed in allowed_roots):
        raise ValidationError(f"Unsafe backup destination rejected: {member}")
    return destination


def restore_backup(backup_path: Path, root: Path = PROJECT_ROOT) -> dict[str, Any]:
    backup_path = Path(backup_path)
    if not backup_path.is_file():
        raise ValidationError(f"Backup file not found: {backup_path}")
    restored: list[str] = []
    with zipfile.ZipFile(backup_path) as archive:
        names = archive.namelist()
        if "backup-manifest.json" not in names:
            raise ValidationError("Backup manifest is missing")
        try:
            manifest = json.loads(archive.read("backup-manifest.json").decode("utf-8"))
        except (KeyError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValidationError("Backup manifest is invalid") from exc
        if manifest.get("format") != "wifi-security-toolkit-backup":
            raise ValidationError("Unsupported backup format")
        expected = {item["path"]: item for item in manifest.get("files", []) if isinstance(item, dict) and item.get("path")}

        # Validate every member and checksum before writing anything.
        payloads: dict[Path, bytes] = {}
        for member in names:
            if member == "backup-manifest.json" or member.endswith("/"):
                continue
            destination = _safe_member_path(member, root)
            data = archive.read(member)
            info = expected.get(member)
            if info and hashlib.sha256(data).hexdigest() != info.get("sha256"):
                raise ValidationError(f"Backup checksum mismatch: {member}")
            payloads[destination] = data

        for destination, data in payloads.items():
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            restored.append(destination.relative_to(root.resolve()).as_posix())
    return {"backup_path": str(backup_path), "restored_files": sorted(restored), "file_count": len(restored)}
