"""Bounded live network monitoring with event logging."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable, Optional

from .advanced import enrich_devices
from .core import ValidationError, require_authorization, utc_now
from .device_discovery import discover_devices
from .network_analyzer import dns_servers, gateway_detection, interfaces, ping_host


def bandwidth_counters() -> dict[str, Any]:
    """Read Linux/Termux interface byte counters where exposed."""
    proc = Path("/proc/net/dev")
    totals = {"rx_bytes": 0, "tx_bytes": 0, "interfaces": {}}
    try:
        lines = proc.read_text(encoding="utf-8", errors="ignore").splitlines()[2:]
    except OSError:
        return {**totals, "supported": False, "message": "[NOT SUPPORTED ON THIS PLATFORM] Interface counters are not exposed."}
    for line in lines:
        if ":" not in line:
            continue
        name, values = line.split(":", 1)
        name = name.strip()
        fields = values.split()
        if name == "lo" or len(fields) < 16:
            continue
        try:
            rx, tx = int(fields[0]), int(fields[8])
        except ValueError:
            continue
        totals["interfaces"][name] = {"rx_bytes": rx, "tx_bytes": tx}
        totals["rx_bytes"] += rx
        totals["tx_bytes"] += tx
    totals["supported"] = bool(totals["interfaces"])
    if not totals["supported"]:
        totals["message"] = "[NOT SUPPORTED ON THIS PLATFORM] No non-loopback counters were exposed."
    return totals


def bandwidth_rate(previous: dict[str, Any], current: dict[str, Any], seconds: float) -> dict[str, Any]:
    if seconds <= 0:
        raise ValidationError("Monitoring interval must be positive")
    rx_delta = max(0, int(current.get("rx_bytes", 0)) - int(previous.get("rx_bytes", 0)))
    tx_delta = max(0, int(current.get("tx_bytes", 0)) - int(previous.get("tx_bytes", 0)))
    return {
        "rx_bytes_delta": rx_delta,
        "tx_bytes_delta": tx_delta,
        "download_mbps": round((rx_delta * 8) / seconds / 1_000_000, 3),
        "upload_mbps": round((tx_delta * 8) / seconds / 1_000_000, 3),
    }


def monitor_network(
    duration_seconds: float = 60,
    interval_seconds: float = 5,
    include_devices: bool = False,
    authorized: bool = False,
    database: Any = None,
    event_manager: Any = None,
    sleep: Callable[[float], None] = time.sleep,
    max_samples: int = 1000,
) -> dict[str, Any]:
    if duration_seconds <= 0 or duration_seconds > 86400:
        raise ValidationError("Duration must be between 1 second and 24 hours")
    if interval_seconds <= 0 or interval_seconds > 3600:
        raise ValidationError("Interval must be between 1 second and 1 hour")
    if include_devices:
        require_authorization(authorized, "discover devices during monitoring")

    samples: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    previous_counters: Optional[dict[str, Any]] = None
    previous_dns: Optional[list[str]] = None
    previous_gateway_available: Optional[bool] = None
    known_macs: set[str] = set()
    elapsed = 0.0

    while elapsed <= duration_seconds and len(samples) < max_samples:
        gateway_info = gateway_detection()
        gateway = gateway_info.get("address")
        ping = ping_host(gateway, count=1, timeout=4) if gateway else {"success": False, "error": "Gateway not detected"}
        counters = bandwidth_counters()
        rate = bandwidth_rate(previous_counters, counters, interval_seconds) if previous_counters else {
            "rx_bytes_delta": 0, "tx_bytes_delta": 0, "download_mbps": 0.0, "upload_mbps": 0.0
        }
        current_dns = dns_servers()
        sample = {
            "timestamp_utc": utc_now(),
            "gateway": gateway,
            "gateway_confidence": gateway_info.get("confidence"),
            "gateway_available": bool(ping.get("success")),
            "latency_ms": ping.get("average_ms"),
            "dns_servers": current_dns,
            "rx_bytes": counters.get("rx_bytes"),
            "tx_bytes": counters.get("tx_bytes"),
            "bandwidth": rate,
            "bandwidth_supported": counters.get("supported", False),
            "interfaces": [item.get("name") for item in interfaces() if str(item.get("state", "")).upper() == "UP"],
        }

        if previous_dns is not None and current_dns != previous_dns:
            event = {"type": "dns_changed", "before": previous_dns, "after": current_dns, "timestamp_utc": sample["timestamp_utc"]}
            events.append(event)
            if event_manager:
                event_manager.emit("dns_changed", event)
        if previous_gateway_available is not None and sample["gateway_available"] != previous_gateway_available:
            event = {
                "type": "gateway_availability_changed",
                "gateway": gateway,
                "available": sample["gateway_available"],
                "timestamp_utc": sample["timestamp_utc"],
            }
            events.append(event)
            if event_manager:
                event_manager.emit("gateway_availability_changed", event)

        if include_devices:
            devices, messages = discover_devices()
            devices = enrich_devices(devices)
            sample["device_count"] = len(devices)
            sample["device_messages"] = messages
            current_macs = {str(device.get("mac", "")).lower() for device in devices if device.get("mac")}
            if known_macs:
                for mac in sorted(current_macs - known_macs):
                    device = next((item for item in devices if str(item.get("mac", "")).lower() == mac), {"mac": mac})
                    event = {"type": "new_device", "device": device, "timestamp_utc": sample["timestamp_utc"]}
                    events.append(event)
                    if event_manager:
                        event_manager.emit("new_device", event)
            known_macs.update(current_macs)
            if database is not None:
                sample["inventory"] = database.upsert_devices(devices, mark_known=False)

        samples.append(sample)
        if database is not None:
            database.record_monitor_sample(sample)
        previous_counters = counters
        previous_dns = current_dns
        previous_gateway_available = sample["gateway_available"]

        if elapsed >= duration_seconds:
            break
        step = min(interval_seconds, duration_seconds - elapsed)
        sleep(step)
        elapsed += step

    return {
        "duration_seconds": duration_seconds,
        "interval_seconds": interval_seconds,
        "sample_count": len(samples),
        "samples": samples,
        "events": events,
        "device_discovery_included": include_devices,
        "note": "Monitoring is bounded by duration. Device discovery runs only with explicit authorization.",
    }
