# WiFi Security Toolkit

A defensive, modular WiFi and local-network security toolkit for:

- Android Termux
- Kali Linux
- Ubuntu Linux
- Debian Linux

It uses Python 3 standard library only. System tools such as Termux:API,
NetworkManager, `iw`, `iwlist`, `ip`, and `ping` are used when available.

> **Authorized use only:** Use this toolkit only on networks you own or have
> explicit permission to assess. It does not crack passwords, capture
> handshakes, deauthenticate clients, perform packet injection, or attack
> third-party networks.

## Features

1. **WiFi Scanner** — SSID, BSSID, channel, frequency, signal, and security type where the OS exposes them.
2. **Network Analyzer** — hostname, local IPs, gateway, DNS, interfaces, and current WiFi information.
3. **WiFi Security Audit** — detects Open, WEP, legacy WPA, TKIP, visible WPS, congested channels, and duplicate SSIDs with different security.
4. **Connected Devices** — discovers devices on your own private IPv4 LAN using ping and ARP/neighbor data.
5. **Router Security Checker** — checks a small set of common router ports and provides a manual hardening checklist.
6. **Password Strength Checker** — local-only password policy analysis; passwords are never saved or transmitted.
7. **Network Diagnostics** — gateway ping, DNS lookup, DNS server reachability, and internet TCP check.
8. **Security Report** — creates Markdown and JSON reports in `reports/`.
9. **System Information** — detects Termux/Kali/Ubuntu/Debian and checks dependencies.
10. **Select WiFi / Detailed Audit** — choose a scanned network for detailed defensive analysis. No password guessing.
11. **Signal History** — repeated signal samples and averages.
12. **Channel Recommendation** — recommends less congested 2.4 GHz and 5 GHz channels.
13. **Strong Password Generator** — local generation with `secrets`.
14. **My WiFi QR Code** — QR payload and optional PNG for your own WiFi.
15. **Speed / Ping / DNS Test** — gateway ping, DNS lookup, and approximate 1 MB download test.
16. **Scan History / New Device Check** — compares scans and identifies devices not saved as known.
17. **Pashto / Dari / English menus** — press `L` in the menu.

## Project structure

```text
WIFI-SECURITY-TOOLKIT/
├── main.py
├── install.sh
├── requirements.txt
├── README.md
├── PASHTO_GUIDE.md
├── modules/
│   ├── __init__.py
│   ├── common.py
│   ├── wifi_scanner.py
│   ├── network_analyzer.py
│   ├── security_audit.py
│   ├── device_discovery.py
│   ├── router_checker.py
│   ├── password_checker.py
│   ├── report_generator.py
│   ├── advanced.py
│   └── i18n.py
├── reports/
├── config/
│   └── settings.json
└── tests/
    └── test_toolkit.py
```

## Linux installation: Kali, Ubuntu, Debian

```bash
cd WIFI-SECURITY-TOOLKIT
chmod +x install.sh
./install.sh
python3 main.py
```

The installer uses `apt-get` and may ask for your sudo password. It installs:

- `python3`
- `iproute2`
- `iputils-ping`
- `dnsutils`
- `wireless-tools`
- `iw`
- `network-manager`

Some Linux WiFi scans require NetworkManager permission or `sudo`, depending
on the distribution and wireless driver.

## Android Termux installation

First install **Termux** and **Termux:API** from the same source. F-Droid is
recommended so both apps use matching signatures.

Copy the ZIP file to your phone's **Downloads** folder, then run:

```bash
cd ~/storage/downloads
unzip -o WIFI-SECURITY-TOOLKIT.zip
cp -r WIFI-SECURITY-TOOLKIT ~/
cd ~/WIFI-SECURITY-TOOLKIT
bash install.sh
python main.py
```

If `~/storage/downloads` does not exist, run:

```bash
termux-setup-storage
```

Then allow storage permission and repeat the commands.

For WiFi scanning on Android:

1. Turn **WiFi** on.
2. Turn **Location** on.
3. Grant **Location permission** to the Termux:API app.
4. Run `python main.py --scan`.

Android normally blocks monitor mode and packet injection in Termux. This
toolkit does not need those features. If Android or the phone manufacturer
blocks scan results, the toolkit will explain the limitation instead of
inventing results.

## Usage

Interactive menu:

```bash
python3 main.py
```

On Termux, `python main.py` also works after installation.

Command-line examples:

```bash
python3 main.py --system
python3 main.py --scan
python3 main.py --network
python3 main.py --audit
python3 main.py --diagnostics
python3 main.py --password-check
python3 main.py --report
python3 main.py --selected-audit
python3 main.py --signal-history
python3 main.py --channel
python3 main.py --generate-password
python3 main.py --wifi-qr
python3 main.py --speed-test
python3 main.py --history
python3 main.py --language ps
```

Device discovery and router checking require explicit authorization
confirmation:

```bash
python3 main.py --devices --yes-authorized
python3 main.py --router --yes-authorized
python3 main.py --router --router-ip 192.168.0.1 --yes-authorized
python3 main.py --report --include-devices --yes-authorized
```

## Reports

Reports are saved in:

```text
reports/wifi_security_report_YYYYMMDD_HHMMSS.md
reports/wifi_security_report_YYYYMMDD_HHMMSS.json
reports/wifi_security_report_YYYYMMDD_HHMMSS.html
reports/wifi_security_report_YYYYMMDD_HHMMSS.pdf
```

Reports do not include passwords. They may include SSIDs, BSSIDs, local IP
addresses, MAC addresses, hostnames, gateway, and DNS information, so share
them carefully.

To copy reports to Android Downloads from Termux:

```bash
cp reports/*.md ~/storage/downloads/
cp reports/*.json ~/storage/downloads/
```

## Security recommendations

- Use WPA3-Personal where supported; otherwise WPA2-AES only.
- Use a unique WiFi passphrase of at least 16 characters.
- Disable WPS PIN mode.
- Change the router administrator password; do not reuse the WiFi password.
- Disable remote/WAN administration, Telnet, FTP, and unused UPnP.
- Update router firmware from the official manufacturer source.
- Put guests and untrusted IoT devices on a separate guest network.
- Choose a less congested 5 GHz or 6 GHz channel when available.

## Legal WiFi lab idea

For safe practice, use your own spare router that is not connected to the
internet:

1. Create test SSIDs with Open, WPA2, and WPA3 settings one at a time.
2. Run `--scan` and `--audit` after each change.
3. Compare the scores and recommendations.
4. Test router hardening settings such as WPS off, HTTPS admin, and guest network separation.
5. Generate a report before and after hardening.

Never test a neighbor's, school's, company's, or public network without
explicit written permission from its owner/administrator.

## Troubleshooting

### Termux says `termux-wifi-scaninfo` is missing

Install the Termux:API Android app, then run:

```bash
pkg install termux-api
```

### Termux scan returns no networks

- Enable WiFi.
- Enable Android Location.
- Grant Location permission to Termux:API.
- Wait a few seconds and retry; Android throttles WiFi scans.
- Some manufacturers restrict background WiFi scanning.

### Linux scan returns no networks

Check that WiFi is enabled and NetworkManager is running:

```bash
nmcli radio wifi
nmcli dev status
nmcli dev wifi list --rescan yes
```

If `iw` reports permission denied, try NetworkManager first. Running the
toolkit with `sudo` may help on some systems, but only do that on your own
computer and after reviewing the code.

### Device discovery misses a phone or computer

Some devices block ICMP ping, sleep aggressively, or use client isolation.
Check the router's connected-client page for the authoritative list.

### Router check cannot detect the gateway

Connect to your own WiFi/LAN, disable VPN temporarily if it hides local
routes, and run:

```bash
python3 main.py --network
```

### `python` command not found on Linux

Use:

```bash
python3 main.py
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Limitations

- WiFi scan fields depend on Android, driver, NetworkManager, and permissions.
- WPS detection is only reported when the operating system exposes it.
- Device discovery is limited to a private IPv4 subnet of at most 254 hosts.
- Router port checks use normal TCP connections to a small set of common ports; closed/filtered ports cannot always be distinguished.
- Password entropy is an estimate, not a guarantee.

## License

Use and modify for lawful, defensive security assessment and education.
