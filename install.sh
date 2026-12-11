#!/usr/bin/env bash
# WiFi Security Toolkit Enterprise Edition installer.
# Termux, Kali, Ubuntu, and Debian. Required failures are reported clearly.
set -u
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR" || exit 1
GREEN='\033[92m'; YELLOW='\033[93m'; RED='\033[91m'; CYAN='\033[96m'; RESET='\033[0m'
info(){ printf "%b\n" "${CYAN}[*]${RESET} $1"; }
success(){ printf "%b\n" "${GREEN}[+]${RESET} $1"; }
warning(){ printf "%b\n" "${YELLOW}[!]${RESET} $1"; }
error(){ printf "%b\n" "${RED}[-]${RESET} $1"; }
fail(){ error "$1"; exit 1; }
is_termux(){ case "${PREFIX:-}" in *com.termux*) return 0;; esac; [ -d "/data/data/com.termux/files/usr" ]; }
mkdir -p reports config data logs backups || fail "Could not create project directories."

check_python(){
  local bin="$1"
  "$bin" -c 'import sys; print("Python", ".".join(map(str, sys.version_info[:3]))); raise SystemExit(0 if sys.version_info >= (3, 10) else "Python 3.10 or newer is required")'
}

if is_termux; then
  info "Android Termux detected."
  info "Updating Termux packages..."
  pkg update -y || fail "pkg update failed. Check internet/mirror and retry."
  for package in python iproute2 dnsutils termux-api; do
    info "Installing $package..."
    pkg install -y "$package" || fail "Required Termux package failed: $package"
  done
  if ! command -v ping >/dev/null 2>&1; then
    pkg install -y inetutils || warning "ping is unavailable; diagnostics/device discovery will be limited."
  fi
  command -v python >/dev/null 2>&1 || fail "Python was not found after installation."
  check_python python || fail "Python version check failed."
  info "Installing Python dependencies for this user..."
  python -m pip install --user --upgrade pip || warning "pip upgrade failed; continuing with existing pip."
  python -m pip install --user -r requirements-termux.txt || warning "Rich/qrcode installation failed; standard-library fallback UI and QR payload text will still work."
  PYTHON_BIN="python"
  if command -v termux-setup-storage >/dev/null 2>&1 && [ ! -d "$HOME/storage/downloads" ]; then
    info "Android may ask for storage permission."
    termux-setup-storage || warning "Storage setup was not completed."
  fi
  warning "Install Termux:API from the same source as Termux; enable WiFi + Location and grant Location permission."
  warning "[NOT SUPPORTED ON THIS PLATFORM] Monitor mode/packet injection are not required and are normally unavailable in Termux."
else
  DISTRO_ID="unknown"; DISTRO_NAME="Linux"
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    DISTRO_ID="${ID:-unknown}"; DISTRO_NAME="${PRETTY_NAME:-${NAME:-Linux}}"
  fi
  info "Detected: $DISTRO_NAME"
  case "$DISTRO_ID" in
    kali|ubuntu|debian) success "Supported Debian-family distribution." ;;
    *) warning "Untested distribution; Debian package commands will be attempted." ;;
  esac
  command -v apt-get >/dev/null 2>&1 || fail "apt-get not found. Install Python 3.10+, venv, iproute2, ping, DNS tools, iw/wireless-tools, and NetworkManager manually."
  SUDO=""
  if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 || fail "sudo is required for system packages."
    SUDO="sudo"
  fi
  info "Updating package lists..."
  $SUDO apt-get update || fail "apt-get update failed."
  info "Installing system dependencies..."
  $SUDO apt-get install -y python3 python3-venv python3-pip iproute2 iputils-ping dnsutils wireless-tools iw network-manager || fail "System dependency installation failed."
  command -v python3 >/dev/null 2>&1 || fail "python3 not found after installation."
  check_python python3 || fail "Python version check failed."
  if [ ! -x ".venv/bin/python" ]; then
    info "Creating isolated virtual environment..."
    python3 -m venv .venv || fail "Could not create .venv. Install python3-venv and retry."
  fi
  info "Installing Python dependencies into .venv..."
  .venv/bin/python -m pip install --upgrade pip || fail "pip upgrade failed."
  .venv/bin/python -m pip install -r requirements.txt || fail "Python dependency installation failed."
  PYTHON_BIN=".venv/bin/python"
fi

chmod +x main.py install.sh uninstall.sh update.sh 2>/dev/null || warning "Could not set executable bits; use bash script.sh and python main.py."
info "Validating installation..."
"$PYTHON_BIN" -m compileall -q main.py modules tests || fail "Python syntax validation failed."
"$PYTHON_BIN" main.py --version || fail "CLI version validation failed."
"$PYTHON_BIN" main.py --dependencies >/dev/null || fail "Dependency report validation failed."
success "Installation finished successfully."
printf "\nRun:\n  %s main.py\n  %s main.py --system\n  %s main.py --scan\n" "$PYTHON_BIN" "$PYTHON_BIN" "$PYTHON_BIN"
