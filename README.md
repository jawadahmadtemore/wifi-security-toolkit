# WiFi Security Toolkit — Enterprise Edition

![Version](https://img.shields.io/badge/version-2.1.1-blue)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A defensive, terminal-only WiFi and local-network security toolkit for
Android Termux, Kali Linux, Ubuntu, and Debian. It provides authorized WiFi
scanning, network intelligence, device inventory, router/firewall/DNS/TLS
assessment, CVE lookup, bounded monitoring, backup/restore, and professional
reports.

> **Authorized use only.** Use this project only on networks you own or have
> explicit permission to assess. It does not crack or guess passwords, harvest
> credentials, deauthenticate clients, create evil-twin networks, intercept
> traffic, or attack third-party networks.

Repository placeholder:

```text
https://github.com/jawadahmadtemore/wifi-security-toolkit
```

## Features

### Network and WiFi intelligence

- WiFi scan: SSID, BSSID, channel, frequency, signal, encryption.
- Selected-network detailed security audit.
- Signal history and channel recommendation.
- Local IPv4/IPv6, gateway, DNS, interfaces, current WiFi.
- Wireless adapter information where the OS exposes it.
- Text network topology.
- DNS analyzer and DNS security checker.

### Device intelligence

- Authorized private-LAN device discovery.
- MAC vendor and randomized-MAC detection.
- Hostname detection.
- SQLite device inventory and history.
- New/unknown device alerts and known-device marking.

### Security assessment

- WPA/WPA2/WPA3/WEP/TKIP/WPS configuration audit.
- Router management-port and hardening checklist.
- Host firewall audit for UFW, firewalld, nftables, and iptables where supported.
- SSL/TLS certificate, expiry, SAN, protocol, cipher, and fingerprint check.
- Firmware version review with official advisory guidance.
- Weak-encryption and configuration warnings.

### Vulnerability management

- NVD CVE lookup by exact CVE ID or keyword/product.
- CVSS score, severity category, vector, CWE weaknesses, references/advisories.
- Patch and mitigation recommendations.
- SQLite vulnerability history.
- Optional `NVD_API_KEY` environment variable; the key is never stored or logged.

An open port or service banner alone is never treated as proof of a
vulnerability. Confirm vendor, model, version, and configuration first.

### Monitoring and utilities

- Bounded live monitoring: gateway availability, latency, bandwidth counters,
  DNS changes, optional authorized new-device checks, event logging.
- Password strength checker and strong password generator.
- WiFi Credential Security Auditor: scan/select a network, analyze a
  candidate password list **locally only** (aggregate strength/common/
  SSID-derived risk, never tested against a network), and optionally test
  **one** password you own in a single authorized connection attempt
  (Linux/NetworkManager; unsupported on Android Termux) with explicit
  confirmation and a persisted cooldown. Passwords are never stored,
  logged, or reported.
- Own-WiFi QR payload/image.
- Speed, ping, and DNS test.
- Backup/restore with manifest, SHA-256 checks, and safe path validation.
- System and dependency checker.
- English-only interface and documentation.
- Rich terminal UI with automatic standard-library fallback for small screens
  and constrained Termux installs.

### Reporting

Reports are generated as:

- Markdown
- JSON
- HTML
- PDF
- CSV

Reports include risk score, finding counts, remediation recommendations,
topology, device inventory, channel recommendation, diagnostics, recent
events, and vulnerability history. Passwords and API keys are not included.

## Screenshot

Terminal menu sample: [`docs/assets/menu.txt`](docs/assets/menu.txt)

```text
WiFi Security Toolkit — Enterprise Edition v2.1.1
[1] WiFi Scanner
[2] Network Analyzer
[3] WiFi Security Audit
[4] Connected Devices
[5] Router Security Checker
...
[17] Network Topology
[18] Device Inventory
[19] Firewall Audit
[20] DNS Security Checker
[21] SSL/TLS Certificate Checker
[22] CVE / Vulnerability Lookup
[23] Live Network Monitor
[24] Backup / Restore
[25] Dependency Checker
[26] WiFi Credential Security Auditor
[0] Exit
```

## Supported platforms

| Platform | Support | Notes |
|---|---|---|
| Android Termux | Yes | Requires Termux:API app, WiFi + Location, and location permission for scans. Firewall/adapter details are limited. |
| Kali Linux | Yes | NetworkManager/`iw` where available; some scans/firewall checks may need permissions. |
| Ubuntu | Yes | Virtual environment is created by installer. |
| Debian | Yes | Virtual environment is created by installer. |

Unsupported capabilities display:

```text
[NOT SUPPORTED ON THIS PLATFORM]
```

Android normally does not provide monitor mode or packet injection in Termux.
This toolkit does not require them.

## Installation

### Android Termux

Install **Termux** and **Termux:API** from the same source; F-Droid is
recommended. Then clone the repository and run the installer:

```bash
termux-setup-storage
pkg install -y git
cd ~
git clone https://github.com/jawadahmadtemore/wifi-security-toolkit.git
cd wifi-security-toolkit
bash install.sh
python main.py
```

If the repository is private, Git will ask for your GitHub username and a
personal access token with repository access. Never share that token.

ZIP alternative: copy `WIFI-SECURITY-TOOLKIT-v2.1.1.zip` to Downloads, then run:

```bash
termux-setup-storage
pkg install -y unzip
unzip -o ~/storage/downloads/WIFI-SECURITY-TOOLKIT-v2.1.1.zip -d ~
cd ~/WIFI-SECURITY-TOOLKIT
bash install.sh
python main.py
```

For WiFi scanning:

1. Turn WiFi on.
2. Turn Location on.
3. Grant Location permission to Termux:API.
4. Run `python main.py --scan`.

### Kali Linux

```bash
git clone https://github.com/jawadahmadtemore/wifi-security-toolkit.git
cd wifi-security-toolkit
chmod +x install.sh
./install.sh
.venv/bin/python main.py
```

### Ubuntu

```bash
git clone https://github.com/jawadahmadtemore/wifi-security-toolkit.git
cd wifi-security-toolkit
chmod +x install.sh
./install.sh
.venv/bin/python main.py
```

### Debian

```bash
git clone https://github.com/jawadahmadtemore/wifi-security-toolkit.git
cd wifi-security-toolkit
chmod +x install.sh
./install.sh
.venv/bin/python main.py
```

### Update

Git checkout:

```bash
bash update.sh
```

ZIP/update package in Termux:

```bash
cd ~/WIFI-SECURITY-TOOLKIT
unzip -o ~/storage/downloads/WIFI-SECURITY-TOOLKIT-v2.1.1-update.zip
bash install.sh
python main.py
```

Configuration, database, reports, logs, and backups are preserved.

### Uninstall

```bash
bash uninstall.sh
```

This removes only `.venv` and Python caches. It does not delete source,
configuration, database, reports, logs, or backups.

## Quick start

```bash
python main.py --version
python main.py --system
python main.py --dependencies
python main.py --scan
python main.py --network
python main.py --audit
python main.py --topology
python main.py --report
```

On Linux after installation, replace `python` with `.venv/bin/python` if the
virtual environment is not activated.

## All commands

```text
python main.py
python main.py --help
python main.py --version
python main.py --scan
python main.py --network
python main.py --audit
python main.py --devices --yes-authorized
python main.py --router --yes-authorized
python main.py --router --router-ip 192.168.1.1 --yes-authorized
python main.py --password-check
python main.py --diagnostics
python main.py --report
python main.py --csv-report
python main.py --report --include-devices --yes-authorized
python main.py --system
python main.py --selected-audit
python main.py --signal-history
python main.py --channel
python main.py --generate-password
python main.py --wifi-qr
python main.py --speed-test
python main.py --history
python main.py --history --yes-authorized
python main.py --monitor --duration 60 --interval 5
python main.py --monitor --duration 60 --interval 5 --monitor-devices --yes-authorized
python main.py --topology
python main.py --topology --yes-authorized
python main.py --inventory
python main.py --firewall
python main.py --dns-security example.com
python main.py --tls-check example.com
python main.py --cve CVE-2021-44228
python main.py --cve "router model firmware"
python main.py --backup
python main.py --restore backups/wifi_security_toolkit_backup_YYYYMMDD_HHMMSS.zip
python main.py --dependencies
python main.py --credential-audit
python main.py --credential-audit --candidate-file ~/candidates.txt --credential-report
python main.py --candidate-file ~/candidates.txt
```

## Usage examples

### Authorized device inventory

```bash
python main.py --devices --yes-authorized
python main.py --inventory
```

### Monitor gateway/DNS/bandwidth for two minutes

```bash
python main.py --monitor --duration 120 --interval 5
```

### Monitor with authorized new-device checks

```bash
python main.py --monitor --duration 120 --interval 10 --monitor-devices --yes-authorized
```

### TLS and CVE checks

```bash
python main.py --tls-check example.com
python main.py --cve CVE-2021-44228
```

Optional NVD API key, set only in the current shell environment:

```bash
export NVD_API_KEY="your-key-here"
python main.py --cve CVE-2021-44228
unset NVD_API_KEY
```

Never commit an API key to Git.

### WiFi Credential Security Auditor

Menu option `26`, or:

```bash
python main.py --credential-audit
python main.py --candidate-file ~/candidates.txt
```

The auditor scans nearby networks (SSID, BSSID, signal, channel,
encryption), lets you select one, and can analyze a candidate password
file locally: strength distribution, length statistics, complexity, and
common/SSID-derived/date-like risk counts. Candidate entries are **never**
tested against a network and never appear in reports, logs, or the
database. Files are capped at 1 MB / 10,000 lines.

Optionally, the network owner may test **one** password in a single normal
connection attempt. This requires typing `AUTHORIZED`, re-typing the SSID,
and entering the password at a hidden prompt (never as a CLI argument).
A persisted cooldown applies between attempts. On Linux with
NetworkManager the secret is passed to `nmcli --ask` via stdin, not process
arguments; NetworkManager may save a normal connection profile on success.
On Android Termux, programmatic connection attempts are not available, so
the module reports `[NOT SUPPORTED ON THIS PLATFORM]` and suggests manual
verification in Android Wi-Fi settings. Open and hidden networks are refused.

Configuration in `config/settings.json`:

```json
"credential_audit": {"cooldown_seconds": 300, "max_attempts_per_run": 1}
```

The cooldown has a hard minimum of 60 seconds and one attempt per run
cannot be configured away. Reports are written to
`reports/credential_audit_<timestamp>.md` and `.json` with aggregate
metadata and the attempt outcome only — no passwords.

### Backup and restore

```bash
python main.py --backup
python main.py --restore backups/wifi_security_toolkit_backup_YYYYMMDD_HHMMSS.zip
```

Backups include configuration, SQLite data, reports, and logs. Secrets,
tokens, private keys, source code, and virtual environments are excluded.

## Project structure

```text
WIFI-SECURITY-TOOLKIT/
├── main.py
├── install.sh
├── uninstall.sh
├── update.sh
├── requirements.txt
├── requirements-termux.txt
├── README.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE
├── .github/workflows/ci.yml
├── docs/
│   ├── AUDIT_ENTERPRISE.md
│   ├── RELEASE_NOTES_v2.1.1.md
│   └── assets/menu.txt
├── modules/
│   ├── core.py
│   ├── database.py
│   ├── ui.py
│   ├── common.py
│   ├── wifi_scanner.py
│   ├── network_analyzer.py
│   ├── network_intelligence.py
│   ├── security_audit.py
│   ├── security_assessment.py
│   ├── device_discovery.py
│   ├── router_checker.py
│   ├── password_checker.py
│   ├── vulnerability.py
│   ├── credential_auditor.py
│   ├── monitoring.py
│   ├── backup.py
│   ├── report_generator.py
│   ├── advanced.py
│   └── i18n.py
├── config/settings.json
├── data/
├── logs/
├── backups/
├── reports/
└── tests/
    ├── test_toolkit.py
    ├── test_enterprise.py
    └── test_credential_auditor.py
```

## Dependencies

Python 3.10+ and:

- `rich` — professional terminal UI; fallback UI works without it.
- `qrcode` — optional WiFi QR PNG generation; payload text works without it.

System tools where available:

- Termux: `python`, `iproute2`, `dnsutils`, `termux-api`, Android `ping`.
- Linux: `python3`, `python3-venv`, `python3-pip`, `iproute2`,
  `iputils-ping`, `dnsutils`, `wireless-tools`, `iw`, `network-manager`.

## Troubleshooting

### Termux scan returns no networks

Enable WiFi and Location, grant Location permission to Termux:API, wait 30
seconds for Android scan throttling, and retry:

```bash
python main.py --scan
termux-wifi-scaninfo
```

### Rich is missing

The toolkit automatically uses the standard-library UI. Install dependencies:

```bash
bash install.sh
```

### Gateway or DNS shows None on Android

Android may hide route/DNS details from Termux. The toolkit tries route data,
Android properties, and a clearly labelled inferred private-subnet gateway
candidate. Confirm the router address in Android WiFi details or the router
admin page.

### Firewall audit is unsupported

Termux cannot expose Android host firewall configuration. On Linux, UFW,
firewalld, nftables, or iptables may require sudo to read full rules. The
toolkit does not escalate privileges automatically.

### CVE lookup fails or is rate-limited

Check internet access. NVD may rate-limit anonymous requests; wait or set
`NVD_API_KEY` in the environment. Offline CVE results are not fabricated.

### Device discovery misses devices

Some devices block ping, sleep, randomize MAC addresses, or are isolated by
the access point. Check the router client list for authoritative inventory.

### Linux WiFi scan returns no networks

```bash
nmcli radio wifi
nmcli dev status
nmcli dev wifi list --rescan yes
```

## Testing

```bash
python3 -m unittest discover -s tests -v
python3 -m pytest -q
bash -n install.sh uninstall.sh update.sh
```

Pytest is optional for local use; tests are written to run under both pytest
and unittest. CI installs pytest.

## Security disclaimer

This is a defensive assessment and education tool. Only scan, monitor, or
audit networks and devices you own or have explicit permission to assess.
Reports may contain SSIDs, BSSIDs, IP/MAC addresses, hostnames, topology, and
inventory data; store and share them carefully.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Security reports should follow
[`SECURITY.md`](SECURITY.md).

## License

MIT License. See [`LICENSE`](LICENSE).
