"""SQLite persistence for inventory, scans, events, CVEs, and monitoring."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Optional

from .core import DATA_DIR, redact, utc_now


DEFAULT_DB_PATH = DATA_DIR / "toolkit.db"


class ToolkitDatabase:
    def __init__(self, path: Path = DEFAULT_DB_PATH):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def initialize(self) -> None:
        with self.connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    mac TEXT UNIQUE,
                    ip TEXT,
                    hostname TEXT,
                    vendor TEXT,
                    role TEXT,
                    known INTEGER NOT NULL DEFAULT 0,
                    first_seen_utc TEXT NOT NULL,
                    last_seen_utc TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS device_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    mac TEXT,
                    ip TEXT,
                    event TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    network_count INTEGER NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cve_id TEXT NOT NULL,
                    query TEXT,
                    cvss_score REAL,
                    severity TEXT,
                    published_utc TEXT,
                    last_modified_utc TEXT,
                    timestamp_utc TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS monitor_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    gateway TEXT,
                    gateway_available INTEGER,
                    latency_ms REAL,
                    dns_servers_json TEXT NOT NULL DEFAULT '[]',
                    rx_bytes INTEGER,
                    tx_bytes INTEGER,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac);
                CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp_utc);
                CREATE INDEX IF NOT EXISTS idx_vuln_cve ON vulnerabilities(cve_id);
                """
            )

    @staticmethod
    def _json(value: Any) -> str:
        return json.dumps(redact(value), ensure_ascii=False, sort_keys=True)

    def upsert_devices(self, devices: list[dict[str, Any]], mark_known: bool = False) -> dict[str, Any]:
        now = utc_now()
        new_devices: list[dict[str, Any]] = []
        unknown_devices: list[dict[str, Any]] = []
        with self.connect() as db:
            for device in devices:
                mac = str(device.get("mac") or "").lower()
                if mac == "unknown":
                    mac = ""
                existing = None
                if mac:
                    existing = db.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
                if existing is None and device.get("ip"):
                    existing = db.execute(
                        "SELECT * FROM devices WHERE ip = ? AND (mac IS NULL OR mac = '')",
                        (device.get("ip"),),
                    ).fetchone()
                known = bool(mark_known or (existing and existing["known"]))
                values = (
                    mac or None,
                    device.get("ip"),
                    device.get("hostname"),
                    device.get("vendor"),
                    device.get("role"),
                    int(known),
                    existing["first_seen_utc"] if existing else now,
                    now,
                    self._json(device),
                )
                if existing:
                    db.execute(
                        """
                        UPDATE devices SET mac=?, ip=?, hostname=?, vendor=?, role=?,
                        known=?, first_seen_utc=?, last_seen_utc=?, details_json=?
                        WHERE id=?
                        """,
                        (*values, existing["id"]),
                    )
                    event = "seen"
                else:
                    db.execute(
                        """
                        INSERT INTO devices
                        (mac, ip, hostname, vendor, role, known, first_seen_utc, last_seen_utc, details_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        values,
                    )
                    event = "new_device"
                    new_devices.append(device)
                if not known:
                    unknown_devices.append(device)
                db.execute(
                    "INSERT INTO device_history (mac, ip, event, timestamp_utc, details_json) VALUES (?, ?, ?, ?, ?)",
                    (mac or None, device.get("ip"), event, now, self._json(device)),
                )
        return {
            "new_devices": new_devices,
            "unknown_devices": unknown_devices,
            "inventory_count": len(self.list_devices()),
        }

    def list_devices(self, known_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM devices"
        if known_only:
            query += " WHERE known = 1"
        query += " ORDER BY last_seen_utc DESC, ip"
        with self.connect() as db:
            rows = db.execute(query).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["known"] = bool(item["known"])
            item["details"] = json.loads(item.pop("details_json") or "{}")
            result.append(item)
        return result

    def device_history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM device_history ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),)
            ).fetchall()
        return [dict(row) for row in rows]

    def record_scan(self, networks: list[dict[str, Any]]) -> int:
        with self.connect() as db:
            cursor = db.execute(
                "INSERT INTO scans (timestamp_utc, network_count, details_json) VALUES (?, ?, ?)",
                (utc_now(), len(networks), self._json({"networks": networks})),
            )
            return int(cursor.lastrowid)

    def record_event(self, name: str, details: Optional[dict[str, Any]] = None, timestamp_utc: Optional[str] = None) -> int:
        with self.connect() as db:
            cursor = db.execute(
                "INSERT INTO events (name, timestamp_utc, details_json) VALUES (?, ?, ?)",
                (name, timestamp_utc or utc_now(), self._json(details or {})),
            )
            return int(cursor.lastrowid)

    def list_events(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json") or "{}")
            result.append(item)
        return result

    def record_vulnerabilities(self, query: str, vulnerabilities: list[dict[str, Any]]) -> int:
        now = utc_now()
        with self.connect() as db:
            for item in vulnerabilities:
                db.execute(
                    """
                    INSERT INTO vulnerabilities
                    (cve_id, query, cvss_score, severity, published_utc, last_modified_utc, timestamp_utc, details_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item.get("cve_id"),
                        query,
                        item.get("cvss_score"),
                        item.get("severity"),
                        item.get("published"),
                        item.get("last_modified"),
                        now,
                        self._json(item),
                    ),
                )
        return len(vulnerabilities)

    def vulnerability_history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM vulnerabilities ORDER BY id DESC LIMIT ?", (max(1, min(limit, 500)),)
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json") or "{}")
            result.append(item)
        return result

    def record_monitor_sample(self, sample: dict[str, Any]) -> int:
        with self.connect() as db:
            cursor = db.execute(
                """
                INSERT INTO monitor_samples
                (timestamp_utc, gateway, gateway_available, latency_ms, dns_servers_json, rx_bytes, tx_bytes, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sample.get("timestamp_utc") or utc_now(),
                    sample.get("gateway"),
                    None if sample.get("gateway_available") is None else int(bool(sample.get("gateway_available"))),
                    sample.get("latency_ms"),
                    self._json(sample.get("dns_servers", [])),
                    sample.get("rx_bytes"),
                    sample.get("tx_bytes"),
                    self._json(sample),
                ),
            )
            return int(cursor.lastrowid)

    def summary(self) -> dict[str, Any]:
        with self.connect() as db:
            counts = {}
            for table in ("devices", "device_history", "scans", "events", "vulnerabilities", "monitor_samples"):
                counts[table] = db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        return {"path": str(self.path), "counts": counts}
