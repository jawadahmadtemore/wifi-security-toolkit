# Changelog

## v2.1.1

- WiFi QR now asks whether to use the current connected WiFi (automatic SSID/security) or manual entry.
- QR payload is no longer printed when the QR image is created.

## v2.1.0

- Added WiFi Credential Security Auditor (menu 26, `--credential-audit`):
  local-only candidate password analysis with aggregate reporting, and at
  most one authorized connection attempt per run with explicit confirmation,
  SSID re-entry, and a persisted cooldown. Passwords are never stored,
  logged, or reported. Android Termux reports the connection test as
  unsupported instead of faking success.

## v2.0.2

- Updated README repository and `git clone` links to the official project repository.

## v2.0.1

- Simplified to an English-only interface and documentation.
- Legacy configuration values are normalized automatically.

## v2.0.0 — Enterprise Edition

- Added core engine, module manager, configuration manager, audit logging, event manager, validation, and authorization/scope checks.
- Added SQLite database for device inventory/history, scans, events, vulnerability history, and monitor samples.
- Added Rich terminal UI with standard-library fallback and small-screen menu.
- Added network topology, IPv6 analysis, DNS analyzer, and wireless adapter information.
- Added device inventory, manufacturer/randomized-MAC detection, and new/unknown device alerts.
- Added firewall audit, DNS security checker, SSL/TLS certificate checker, configuration audit, and firmware review.
- Added NVD CVE lookup, CVSS categorization, advisory references, patch recommendations, and history.
- Added bounded live monitoring for gateway, latency, bandwidth, DNS changes, optional authorized device checks, and event logging.
- Added backup/restore with manifest, checksums, secret exclusion, and safe path validation.
- Added CSV reports, risk summary, and remediation recommendations.
- Improved installer; added requirements-termux.txt, uninstall.sh, and update.sh.
- Added CONTRIBUTING.md, SECURITY.md, LICENSE, release notes, audit/design document, menu sample, and GitHub Actions CI.
- Expanded automated tests with mocked CVE/monitoring/network behavior.

## v1.1.0

- Gateway/DNS/interface/installer/scanner fixes.
- Menu improvements, selected-network audit, signal history, channel recommendation.
- Device vendor/new-device check, manual router IP, password generator, own-WiFi QR.
- Speed/ping/DNS test, scan history, Markdown/JSON/HTML/PDF reports.

## v1.0.0

- Initial defensive WiFi Security Toolkit for Termux, Kali, Ubuntu, and Debian.
