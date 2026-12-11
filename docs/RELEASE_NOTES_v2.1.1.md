# WiFi Security Toolkit v2.1.1 — Enterprise Edition

## New: WiFi Credential Security Auditor

- Menu option 26 and `--credential-audit` CLI.
- Scan and select a nearby network (SSID, BSSID, signal, channel, encryption).
- Candidate password files are analyzed locally only: aggregate strength,
  length, complexity, and common/SSID-derived/date-like risk counts.
  Entries are never tested against a network and never stored or reported.
- At most one owner-provided password may be tested per run in a single
  normal connection attempt (Linux/NetworkManager via `nmcli --ask`, secret
  fed via stdin), after typing `AUTHORIZED` and re-typing the SSID.
- Persisted cooldown between attempts (default 300 seconds, minimum 60).
- Android Termux: connection test reports `[NOT SUPPORTED ON THIS PLATFORM]`
  with a manual-verification alternative; scanning and local analysis work.
- Markdown + JSON credential audit reports with aggregate metadata only.
- Also includes the corrected Android Termux `git clone` README instructions.

## Install / update

```bash
git clone https://github.com/jawadahmadtemore/wifi-security-toolkit.git
cd wifi-security-toolkit
bash install.sh
python main.py
```

Update ZIP in Termux:

```bash
cd ~/wifi-security-toolkit-upload/WIFI-SECURITY-TOOLKIT
unzip -o ~/storage/downloads/WIFI-SECURITY-TOOLKIT-v2.1.1-update.zip
bash install.sh
python main.py
```

## Test

```bash
python -m unittest discover -s tests
python main.py --credential-audit
python main.py --candidate-file ~/candidates.txt
```
