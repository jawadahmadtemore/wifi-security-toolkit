#!/usr/bin/env bash
# Safe uninstall: removes only local venv/cache by default.
# It does NOT delete project source, config, database, reports, logs, or backups.
set -u
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR" || exit 1
printf "This removes .venv and Python caches only.\n"
printf "Project files, config, database, reports, logs, and backups will be kept.\n"
printf "Continue? [y/N]: "
read -r answer
case "$answer" in y|Y|yes|YES) ;; *) echo "Cancelled."; exit 0;; esac
rm -rf .venv
find . -type d -name __pycache__ -prune -exec rm -rf {} +
rm -rf .pytest_cache
echo "[+] Virtual environment and caches removed."
echo "[i] To remove everything, back up config/data/reports first, then delete this project folder manually."
