#!/usr/bin/env bash
# SecurAIty — Linux/macOS One-Click Installer
# Usage: curl -fsSL https://securaixty.io/install.sh | bash
# MIT License

set -euo pipefail

# ─── Configuration ────────────────────────────────────────────────────────────
REPO="securaixty/securaixty"
VERSION="${SECURAIXTY_VERSION:-latest}"
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/var/lib/securaixty"
CONFIG_DIR="/etc/securaixty"
RULES_DIR="/usr/share/securaixty/rules"
MODELS_DIR="/usr/share/securaixty/models"
SERVICE_USER="securaixty"
LOG_FILE="/var/log/securaixty-install.log"

# Colors
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'

log()     { echo -e "${BLUE}[SecurAIty]${NC} $*" | tee -a "$LOG_FILE"; }
success() { echo -e "${GREEN}[OK]${NC} $*" | tee -a "$LOG_FILE"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*" | tee -a "$LOG_FILE"; }
error()   { echo -e "${RED}[ERROR]${NC} $*" | tee -a "$LOG_FILE"; exit 1; }

# ─── Header ───────────────────────────────────────────────────────────────────
echo -e "${BOLD}"
echo "  ____                       _    _____ _         "
echo " / ___|  ___  ___ _   _ _ __/ \  |_   _| |_  _   _"
echo " \___ \ / _ \/ __| | | | '__/ _ \   | | | | | | | |"
echo "  ___) |  __/ (__| |_| | | / ___ \  | | | |_| |_| |"
echo " |____/ \___|\___|\__,_|_|/_/   \_\ |_|  \__|\__, |"
echo "                                              |___/ "
echo -e "${NC}"
echo "  AI-Powered Endpoint Detection & Response"
echo "  Version: ${VERSION} | MIT License"
echo ""

# ─── Pre-flight Checks ────────────────────────────────────────────────────────
log "Running pre-flight checks..."

# OS detection
OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
    Linux)  PLATFORM="linux" ;;
    Darwin) PLATFORM="macos" ;;
    *)      error "Unsupported OS: $OS" ;;
esac

case "$ARCH" in
    x86_64|amd64) ARCH_SUFFIX="x86_64" ;;
    aarch64|arm64) ARCH_SUFFIX="aarch64" ;;
    *) error "Unsupported architecture: $ARCH" ;;
esac

success "Platform: ${PLATFORM}-${ARCH_SUFFIX}"

# Check privileges
if [[ "$EUID" -ne 0 ]]; then
    warn "Not running as root. Re-launching with sudo..."
    exec sudo bash "$0" "$@"
fi

# Check dependencies
for cmd in curl tar systemctl; do
    if ! command -v "$cmd" &>/dev/null; then
        warn "Missing: $cmd"
    fi
done

# Kernel version check (for eBPF support)
if [[ "$PLATFORM" == "linux" ]]; then
    KERNEL_VER=$(uname -r | cut -d. -f1-2)
    KERNEL_MAJOR=$(echo "$KERNEL_VER" | cut -d. -f1)
    KERNEL_MINOR=$(echo "$KERNEL_VER" | cut -d. -f2)

    if [[ $KERNEL_MAJOR -lt 4 ]] || [[ $KERNEL_MAJOR -eq 4 && $KERNEL_MINOR -lt 18 ]]; then
        warn "Kernel ${KERNEL_VER} < 4.18: eBPF unavailable, using fallback monitors"
    else
        success "Kernel ${KERNEL_VER}: eBPF supported"
    fi
fi

# ─── Download ─────────────────────────────────────────────────────────────────
DOWNLOAD_BASE="https://github.com/${REPO}/releases"

if [[ "$VERSION" == "latest" ]]; then
    log "Fetching latest release..."
    VERSION=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
        | grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/')
    log "Latest version: $VERSION"
fi

TARBALL="securaixty-${VERSION}-${PLATFORM}-${ARCH_SUFFIX}.tar.gz"
DOWNLOAD_URL="${DOWNLOAD_BASE}/download/${VERSION}/${TARBALL}"
CHECKSUM_URL="${DOWNLOAD_BASE}/download/${VERSION}/checksums.txt"

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

log "Downloading SecurAIty ${VERSION}..."
curl -fsSL --progress-bar "$DOWNLOAD_URL" -o "${TMP_DIR}/${TARBALL}" || \
    error "Download failed. Check your internet connection."

# Verify checksum
log "Verifying checksum..."
curl -fsSL "$CHECKSUM_URL" -o "${TMP_DIR}/checksums.txt" 2>/dev/null || \
    warn "Could not fetch checksums — skipping verification"

if [[ -f "${TMP_DIR}/checksums.txt" ]]; then
    cd "$TMP_DIR"
    if sha256sum --check --ignore-missing checksums.txt; then
        success "Checksum verified"
    else
        error "Checksum mismatch! Installation aborted for security."
    fi
    cd - >/dev/null
fi

# Extract
log "Extracting..."
tar xzf "${TMP_DIR}/${TARBALL}" -C "$TMP_DIR"

# ─── Installation ─────────────────────────────────────────────────────────────
log "Installing SecurAIty..."

# Create directories
install -d -m 755 "$INSTALL_DIR"
install -d -m 700 "$DATA_DIR"
install -d -m 755 "$CONFIG_DIR"
install -d -m 755 "$RULES_DIR"
install -d -m 755 "$MODELS_DIR"
install -d -m 700 "${DATA_DIR}/quarantine"
install -d -m 755 /var/log/securaixty

success "Directories created"

# Create service user
if ! id "$SERVICE_USER" &>/dev/null; then
    useradd --system --no-create-home --shell /usr/sbin/nologin \
        --comment "SecurAIty EDR Service" "$SERVICE_USER" || true
    success "Service user created: $SERVICE_USER"
fi

# Install binaries
DIST_DIR="${TMP_DIR}/securaixty-${VERSION}"
install -m 755 "${DIST_DIR}/bin/securaixty-agent" "${INSTALL_DIR}/securaixty-agent"
install -m 755 "${DIST_DIR}/bin/securaixty"       "${INSTALL_DIR}/securaixty" 2>/dev/null || true

success "Binaries installed to $INSTALL_DIR"

# Install rules
cp -r "${DIST_DIR}/rules/yara/"   "${RULES_DIR}/yara/"   2>/dev/null || true
cp -r "${DIST_DIR}/rules/sigma/"  "${RULES_DIR}/sigma/"  2>/dev/null || true
success "Detection rules installed"

# Install ML models
cp "${DIST_DIR}/models/"*.onnx "$MODELS_DIR/" 2>/dev/null || \
    warn "No pre-trained models found — detection will use rules only"

# Install default config
if [[ ! -f "${CONFIG_DIR}/agent.toml" ]]; then
    install -m 640 "${DIST_DIR}/config/default.toml" "${CONFIG_DIR}/agent.toml"
    # Generate random encryption key
    ENC_KEY=$(openssl rand -hex 32)
    sed -i "s/encryption_key = \"\"/encryption_key = \"${ENC_KEY}\"/" "${CONFIG_DIR}/agent.toml"
    success "Config installed with generated encryption key"
fi

# Set permissions
chown -R "${SERVICE_USER}:${SERVICE_USER}" "$DATA_DIR"
chown -R root:root "$RULES_DIR" "$MODELS_DIR"
chmod 600 "${CONFIG_DIR}/agent.toml"

# ─── Service Registration ─────────────────────────────────────────────────────

if [[ "$PLATFORM" == "linux" ]]; then
    install_systemd_service
elif [[ "$PLATFORM" == "macos" ]]; then
    install_launchd_service
fi

install_systemd_service() {
    log "Installing systemd service..."
    cat > /etc/systemd/system/securaixty.service << 'UNIT'
[Unit]
Description=SecurAIty EDR Agent
Documentation=https://github.com/securaixty/securaixty
After=network.target syslog.target
Wants=network.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/securaixty-agent
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536
LimitNPROC=65536

# Security hardening
NoNewPrivileges=no       # Must be no — agent needs privileges for kernel monitoring
ProtectSystem=no         # Must be no — agent monitors system
AmbientCapabilities=CAP_SYS_PTRACE CAP_NET_ADMIN CAP_SYS_MODULE CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_SYS_PTRACE CAP_NET_ADMIN CAP_SYS_MODULE CAP_DAC_READ_SEARCH

[Install]
WantedBy=multi-user.target
UNIT

    systemctl daemon-reload
    systemctl enable securaixty
    systemctl start securaixty

    if systemctl is-active --quiet securaixty; then
        success "SecurAIty service started"
    else
        warn "Service may have failed to start — check: journalctl -u securaixty -n 50"
    fi
}

install_launchd_service() {
    log "Installing launchd service (macOS)..."
    cat > /Library/LaunchDaemons/io.securaixty.agent.plist << 'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
    "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.securaixty.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/securaixty-agent</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/var/log/securaixty/agent.log</string>
    <key>StandardOutPath</key>
    <string>/var/log/securaixty/agent.log</string>
    <key>UserName</key>
    <string>root</string>
</dict>
</plist>
PLIST

    launchctl load /Library/LaunchDaemons/io.securaixty.agent.plist
    success "LaunchDaemon installed and started"
}

# ─── UI Installation ──────────────────────────────────────────────────────────
if [[ "$PLATFORM" == "macos" ]]; then
    if [[ -d "${DIST_DIR}/SecurAIty.app" ]]; then
        log "Installing UI..."
        cp -r "${DIST_DIR}/SecurAIty.app" /Applications/
        success "SecurAIty.app installed to /Applications"
    fi
elif [[ "$PLATFORM" == "linux" ]]; then
    if [[ -f "${DIST_DIR}/securaixty.AppImage" ]]; then
        install -m 755 "${DIST_DIR}/securaixty.AppImage" "${INSTALL_DIR}/securaixty-ui"
        # Desktop entry
        cat > /usr/share/applications/securaixty.desktop << 'DESKTOP'
[Desktop Entry]
Name=SecurAIty
Comment=AI-Powered Endpoint Detection & Response
Exec=/usr/local/bin/securaixty-ui
Icon=securaixty
Terminal=false
Type=Application
Categories=System;Security;
DESKTOP
        success "UI installed"
    fi
fi

# ─── Post-install ─────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════╗"
echo "║     SecurAIty installed successfully!        ║"
echo "╚══════════════════════════════════════════════╝${NC}"
echo ""
echo "  Agent status:    systemctl status securaixty"
echo "  View logs:       journalctl -fu securaixty"
echo "  Config file:     ${CONFIG_DIR}/agent.toml"
echo "  Quarantine:      ${DATA_DIR}/quarantine/"
echo "  Event database:  ${DATA_DIR}/events.db"
echo ""
echo "  Launch UI:       securaixty-ui (or find in applications)"
echo ""
echo -e "${YELLOW}  Configure Slack/Discord webhooks in:${NC}"
echo "  ${CONFIG_DIR}/agent.toml → [notifications]"
echo ""
echo "  MIT License. No warranties. For defensive use only."
echo ""
