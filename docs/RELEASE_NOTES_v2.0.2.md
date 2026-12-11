# WiFi Security Toolkit v2.0.2 — Enterprise Edition

## Highlights

- Enterprise core architecture with configuration, logging, events, module manager, validation, and SQLite.
- Rich terminal UI with standard-library fallback.
- Network topology, IPv6/DNS analysis, adapter information, and device inventory.
- Firewall, DNS security, TLS certificate, configuration, and firmware review.
- NVD CVE lookup with CVSS scoring, advisories, patch guidance, and history.
- Bounded live monitoring with bandwidth, latency, gateway, DNS-change, and optional authorized new-device events.
- Backup/restore with manifest and checksum validation.
- Markdown, JSON, HTML, PDF, and CSV reports with risk summary and remediation.
- Improved installer plus uninstall/update scripts.
- English-only interface and documentation, contributing/security policy, MIT license, and CI.
- Legacy configuration values are normalized automatically; no action is needed when upgrading.

## Compatibility

Android Termux, Kali Linux, Ubuntu, and Debian are supported where OS/hardware capabilities allow. Unsupported features are labelled `[NOT SUPPORTED ON THIS PLATFORM]` with alternatives where possible.

## Security

Defensive and authorized use only. No password guessing/cracking, deauthentication, evil twin, credential harvesting, unauthorized access/interception, malware, or persistence.

## Upgrade

Termux ZIP update:

```bash
cd ~/WIFI-SECURITY-TOOLKIT
unzip -o ~/storage/downloads/WIFI-SECURITY-TOOLKIT-v2.0.2-update.zip
bash install.sh
python main.py --version
```

Git checkout:

```bash
bash update.sh
```

Configuration, database, reports, logs, and backups are preserved.
