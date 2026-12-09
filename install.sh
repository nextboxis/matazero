#!/usr/bin/env bash
# =============================================================================
# matazero — Automated Cross-Platform Installer for Linux, Kali Linux & macOS
# =============================================================================
set -euo pipefail

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m' # No Color

echo -e "${CYAN}${BOLD}"
cat << "EOF"
  __  __       _                            
 |  \/  |     | |                           
 | \  / | __ _| |_ __ _ _______ _ __ ___   
 | |\/| |/ _` | __/ _` |_  / _ \ '__/ _ \  
 | |  | | (_| | || (_| |/ /  __/ | | (_) | 
 |_|  |_|\__,_|\__\__,_/___\___|_|  \___/  
       Forensic Image Intelligence Toolkit
EOF
echo -e "${NC}"

echo -e "${CYAN}[*] Checking system environment...${NC}"

# Check Python 3
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}[X] Python 3 is not installed. Please install Python 3.10 or newer.${NC}"
    exit 1
fi

PY_VER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
PY_MAJOR=$(echo "$PY_VER" | cut -d. -f1)
PY_MINOR=$(echo "$PY_VER" | cut -d. -f2)

if [ "$PY_MAJOR" -lt 3 ] || ([ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -lt 10 ]); then
    echo -e "${RED}[X] Python 3.10+ is required. Found Python $PY_VER${NC}"
    exit 1
fi

echo -e "${GREEN}[OK] Found Python $PY_VER${NC}"

# Directory setup
INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$INSTALL_DIR"

# Create/use isolated virtual environment to comply with PEP 668 (Debian/Kali/Ubuntu)
VENV_DIR="${MATAZERO_VENV:-$HOME/.matazero/venv}"
if [ ! -d "$VENV_DIR" ]; then
    echo -e "${CYAN}[*] Creating virtual environment at $VENV_DIR...${NC}"
    if ! python3 -m venv "$VENV_DIR" 2>/dev/null; then
        if command -v apt-get &> /dev/null; then
            echo -e "${YELLOW}[!] python3-venv not available. Installing python3-venv via apt...${NC}"
            sudo apt-get update && sudo apt-get install -y python3-venv python3-pip
            python3 -m venv "$VENV_DIR"
        else
            echo -e "${RED}[X] Failed to create virtual environment. Please install python3-venv.${NC}"
            exit 1
        fi
    fi
else
    echo -e "${GREEN}[OK] Using existing virtual environment at $VENV_DIR${NC}"
fi

VENV_PY="$VENV_DIR/bin/python"
VENV_BIN="$VENV_DIR/bin"

echo -e "${CYAN}[*] Installing matazero core package into virtual environment...${NC}"
"$VENV_PY" -m pip install --upgrade pip "setuptools>=77.0.3" wheel
"$VENV_PY" -m pip install -e .

# Expose CLI launchers in ~/.local/bin if writable
LOCAL_BIN="$HOME/.local/bin"
mkdir -p "$LOCAL_BIN"
for bin_name in matazero mata imgint; do
    if [ -x "$VENV_BIN/$bin_name" ]; then
        ln -sf "$VENV_BIN/$bin_name" "$LOCAL_BIN/$bin_name"
    fi
done
echo -e "${GREEN}[OK] Linked CLI commands into $LOCAL_BIN${NC}"

# Install UNIX Man Page if running on Linux/macOS
if [ -f "docs/man/matazero.1" ]; then
    echo -e "${CYAN}[*] Installing man page (matazero.1)...${NC}"
    MAN_TARGET="/usr/local/share/man/man1"
    if [ -w "$MAN_TARGET" ]; then
        if mkdir -p "$MAN_TARGET" && cp docs/man/matazero.1 "$MAN_TARGET/matazero.1" && chmod 644 "$MAN_TARGET/matazero.1"; then
            echo -e "${GREEN}[OK] Man page installed to $MAN_TARGET/matazero.1${NC}"
        else
            echo -e "${YELLOW}[!] Failed to install man page to $MAN_TARGET (skipped).${NC}"
        fi
    elif command -v sudo &> /dev/null && [ "$EUID" -ne 0 ]; then
        if sudo mkdir -p "$MAN_TARGET" 2>/dev/null && \
           sudo cp docs/man/matazero.1 "$MAN_TARGET/matazero.1" 2>/dev/null && \
           sudo chmod 644 "$MAN_TARGET/matazero.1" 2>/dev/null; then
            echo -e "${GREEN}[OK] Man page installed to $MAN_TARGET/matazero.1 (via sudo)${NC}"
        else
            echo -e "${YELLOW}[!] Could not install man page to $MAN_TARGET via sudo (skipped).${NC}"
        fi
    else
        echo -e "${YELLOW}[!] $MAN_TARGET is not writable; skipping man page installation.${NC}"
    fi
fi

# Optional Shell Completion Setup
echo -e "${CYAN}[*] Setting up shell autocompletion...${NC}"
if [ -f "$HOME/.bashrc" ]; then
    if ! grep -q "_MATAZERO_COMPLETE=bash_source" "$HOME/.bashrc" 2>/dev/null; then
        echo 'eval "$(_MATAZERO_COMPLETE=bash_source matazero)"' >> "$HOME/.bashrc"
        echo -e "${GREEN}[OK] Bash autocompletion added to ~/.bashrc${NC}"
    fi
fi

if [ -f "$HOME/.zshrc" ]; then
    ZFUNC_DIR="$HOME/.zfunc"
    mkdir -p "$ZFUNC_DIR"
    if "$VENV_BIN/matazero" completion zsh > "$ZFUNC_DIR/_matazero" 2>/dev/null; then
        echo -e "${GREEN}[OK] Zsh autocompletion written to ~/.zfunc/_matazero${NC}"
    fi
fi

# Optional Ollama Info (no unverified curl | sh execution)
echo ""
echo -e "${CYAN}${BOLD}--- Local AI Vision Setup (Optional) ---${NC}"
if command -v ollama &> /dev/null; then
    echo -e "${GREEN}[OK] Ollama is already installed.${NC}"
else
    echo -e "${YELLOW}[i] Ollama is not installed. To enable offline local AI vision (matazero ask),${NC}"
    echo -e "${YELLOW}    install Ollama manually from: https://ollama.com/download${NC}"
fi

# Verification
echo ""
echo -e "${CYAN}[*] Verifying installation...${NC}"
"$VENV_BIN/matazero" --version
echo -e "${GREEN}${BOLD}[OK] matazero successfully installed in $VENV_DIR!${NC}"

if ! echo ":$PATH:" | grep -q ":$LOCAL_BIN:"; then
    echo -e "${YELLOW}[i] Note: Ensure $LOCAL_BIN is in your PATH (e.g. export PATH=\"\$HOME/.local/bin:\$PATH\").${NC}"
fi

echo ""
echo -e "${GREEN}${BOLD}Installation Complete!${NC}"
echo -e "Try running:  ${CYAN}matazero --help${NC}"
echo -e "Or directly:  ${CYAN}$VENV_BIN/matazero --help${NC}"
echo -e "View manual:  ${CYAN}man matazero${NC}"
