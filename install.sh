#!/usr/bin/env bash
# WiFi Security Toolkit installer for Android Termux, Kali, Ubuntu, and Debian.
# The Python code uses only the standard library. This script installs system
# tools that expose WiFi/network information where the OS permits it.

set -u

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR" || exit 1

GREEN='\033[92m'
YELLOW='\033[93m'
RED='\033[91m'
CYAN='\033[96m'
RESET='\033[0m'

info() { printf "%b\n" "${CYAN}[*]${RESET} $1"; }
success() { printf "%b\n" "${GREEN}[+]${RESET} $1"; }
warning() { printf "%b\n" "${YELLOW}[!]${RESET} $1"; }
error() { printf "%b\n" "${RED}[-]${RESET} $1"; }

is_termux() {
    case "${PREFIX:-}" in
        *com.termux*) return 0 ;;
    esac
    [ -d "/data/data/com.termux/files/usr" ]
}

mkdir -p reports config

if is_termux; then
    info "Android Termux detected."
    info "Updating Termux packages..."
    pkg update -y || warning "pkg update did not complete; continuing with installation."

    info "Installing Python and network tools..."
    # Install separately so one unavailable optional package does not block
    # the rest. Android normally provides ping; inetutils is only a fallback.
    for package in python iproute2 dnsutils termux-api; do
        if pkg install -y "$package"; then
            success "$package installed or already present."
        else
            warning "$package could not be installed; continuing."
        fi
    done
    if ! command -v ping >/dev/null 2>&1; then
        pkg install -y inetutils || warning "ping is unavailable; some diagnostics/device discovery features will be limited."
    fi
    # Optional QR image support. The toolkit still shows QR payload text without it.
    if command -v python >/dev/null 2>&1; then
        python -m pip install --user qrcode >/dev/null 2>&1 || warning "Optional qrcode package was not installed; QR payload text will still work."
    fi

    if command -v termux-setup-storage >/dev/null 2>&1; then
        info "If Android asks for storage permission, allow it so reports can be copied to Downloads."
        termux-setup-storage || true
    fi

    warning "Install the Termux:API app from the same source as Termux (F-Droid is recommended)."
    warning "Turn on WiFi and Location, then grant Location permission to Termux:API."
    warning "Android normally does not allow monitor mode or packet injection in Termux."
else
    DISTRO_ID="unknown"
    DISTRO_NAME="Linux"
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        DISTRO_ID="${ID:-unknown}"
        DISTRO_NAME="${PRETTY_NAME:-${NAME:-Linux}}"
    fi

    info "Detected: $DISTRO_NAME"
    case "$DISTRO_ID" in
        kali|ubuntu|debian)
            success "Supported Debian-based distribution detected."
            ;;
        *)
            warning "This distribution was not specifically tested. Debian package commands will be attempted if apt-get exists."
            ;;
    esac

    if ! command -v apt-get >/dev/null 2>&1; then
        error "apt-get was not found. Install Python 3, iproute2, iputils-ping, dnsutils, wireless-tools, and NetworkManager manually."
        exit 1
    fi

    SUDO=""
    if [ "$(id -u)" -ne 0 ]; then
        if command -v sudo >/dev/null 2>&1; then
            SUDO="sudo"
        else
            error "Root or sudo access is required to install system packages."
            exit 1
        fi
    fi

    info "Updating package lists..."
    $SUDO apt-get update || warning "apt-get update did not complete; continuing."

    info "Installing Python and network tools..."
    $SUDO apt-get install -y \
        python3 \
        iproute2 \
        iputils-ping \
        dnsutils \
        wireless-tools \
        iw \
        network-manager || {
            error "Some Linux packages could not be installed."
            warning "The toolkit may still work with the tools already present."
        }
fi

chmod +x main.py install.sh 2>/dev/null || true

if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
else
    error "Python was not found after installation."
    exit 1
fi

info "Checking Python syntax..."
if "$PYTHON_BIN" -m compileall -q main.py modules; then
    success "Python files compiled successfully."
else
    error "Python syntax check failed."
    exit 1
fi

success "Installation finished."
printf "\nRun the toolkit with:\n"
printf "  %s main.py\n\n" "$PYTHON_BIN"
printf "Useful commands:\n"
printf "  %s main.py --system\n" "$PYTHON_BIN"
printf "  %s main.py --scan\n" "$PYTHON_BIN"
printf "  %s main.py --report\n" "$PYTHON_BIN"
