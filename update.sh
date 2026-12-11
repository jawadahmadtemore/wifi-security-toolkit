#!/usr/bin/env bash
# Safe update helper. Never overwrites config, database, reports, logs, or backups.
set -u
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR" || exit 1
if [ -d .git ]; then
  command -v git >/dev/null 2>&1 || { echo "[-] git is not installed."; exit 1; }
  if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "[!] Tracked local changes exist. Commit/stash them before updating."
    git status --short
    exit 1
  fi
  echo "[*] Updating with git pull --ff-only..."
  git pull --ff-only || { echo "[-] Update failed; no merge was forced."; exit 1; }
else
  echo "[!] This is not a Git checkout."
  echo "Download the update ZIP and extract it inside this folder with:"
  echo "  unzip -o ~/storage/downloads/WIFI-SECURITY-TOOLKIT-v2.0.1-update.zip"
  echo "Your config, database, reports, logs, and backups are not overwritten by the update ZIP."
  exit 0
fi
if [ -x .venv/bin/python ]; then
  .venv/bin/python -m pip install -r requirements.txt || { echo "[-] Dependency update failed."; exit 1; }
  .venv/bin/python -m compileall -q main.py modules tests || { echo "[-] Validation failed."; exit 1; }
elif command -v python >/dev/null 2>&1; then
  python -m pip install --user -r requirements-termux.txt || echo "[!] Optional Rich/qrcode update failed; fallback UI remains available."
  python -m compileall -q main.py modules tests || { echo "[-] Validation failed."; exit 1; }
fi
echo "[+] Update complete. Config/database/reports were preserved."
