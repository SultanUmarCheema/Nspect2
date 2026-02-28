#!/usr/bin/env bash
# =============================================================================
#  nspect v2.0 — Dependency Installer
#  Run as root (or with sudo) on a Debian/Ubuntu/Kali Linux system.
#  Usage:  sudo bash setup.sh
# =============================================================================

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RST='\033[0m'

info()  { echo -e "${CYAN}[*]${RST} $*"; }
ok()    { echo -e "${GREEN}[+]${RST} $*"; }
warn()  { echo -e "${YELLOW}[!]${RST} $*"; }
err()   { echo -e "${RED}[-]${RST} $*" >&2; }
hdr()   { echo -e "\n${BOLD}${CYAN}━━━  $*  ━━━${RST}"; }

# ── Privilege check ──────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    err "This script must be run as root.  Try:  sudo bash setup.sh"
    exit 1
fi

TOOL_DIR="/opt"
NSPECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# =============================================================================
#  1. System package updates
# =============================================================================
hdr "Updating system packages"
apt-get update -qq
apt-get upgrade -y -qq
ok "System packages updated"

# =============================================================================
#  2. Core apt packages
# =============================================================================
hdr "Installing apt packages"

APT_PKGS=(
    # Networking / scanning
    nmap
    masscan
    netcat-openbsd
    curl
    wget
    dnsutils
    whois
    traceroute
    # Web testing
    nikto
    gobuster
    dirb
    ffuf
    sqlmap
    hydra
    # TLS
    sslscan
    openssl
    # Cloud / misc
    awscli
    jq
    git
    unzip
    python3
    python3-pip
    python3-venv
    ruby
    ruby-dev
    # Extras
    tshark
    tcpdump
    ncat
    iputils-ping
    dnsrecon
    wfuzz
)

MISSING_APT=()
for pkg in "${APT_PKGS[@]}"; do
    if ! dpkg -s "$pkg" &>/dev/null; then
        MISSING_APT+=("$pkg")
    else
        info "  already installed: $pkg"
    fi
done

if [[ ${#MISSING_APT[@]} -gt 0 ]]; then
    info "Installing: ${MISSING_APT[*]}"
    apt-get install -y -qq "${MISSING_APT[@]}"
    ok "apt packages installed"
else
    ok "All apt packages already present"
fi

# =============================================================================
#  3. Python 3 packages
# =============================================================================
hdr "Installing Python packages"

PIP_PKGS=(
    requests
    colorama
    tabulate
    boto3
    botocore
    paramiko
    dnspython
    pyjwt
    cryptography
    trufflehog
    detect-secrets
    s3scanner
    bandit
    semgrep
)

pip3 install -q --upgrade pip
pip3 install -q "${PIP_PKGS[@]}"
ok "Python packages installed"

# =============================================================================
#  4. Go language toolchain (needed for nuclei, amass, etc.)
# =============================================================================
hdr "Checking Go installation"

GO_VERSION="1.22.3"
if ! command -v go &>/dev/null; then
    info "Installing Go ${GO_VERSION}"
    ARCH=$(dpkg --print-architecture)
    case "$ARCH" in
        amd64)  GO_ARCH="amd64" ;;
        arm64)  GO_ARCH="arm64" ;;
        *)      GO_ARCH="amd64" ;;
    esac
    GO_TAR="go${GO_VERSION}.linux-${GO_ARCH}.tar.gz"
    wget -q "https://go.dev/dl/${GO_TAR}" -O "/tmp/${GO_TAR}"
    rm -rf /usr/local/go
    tar -C /usr/local -xzf "/tmp/${GO_TAR}"
    rm "/tmp/${GO_TAR}"
    echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> /etc/profile.d/golang.sh
    export PATH="$PATH:/usr/local/go/bin"
    ok "Go ${GO_VERSION} installed"
else
    GO_INSTALLED=$(go version | awk '{print $3}')
    ok "Go already installed: ${GO_INSTALLED}"
fi

export GOPATH="$HOME/go"
export PATH="$PATH:/usr/local/go/bin:$GOPATH/bin"

# =============================================================================
#  5. Go-based security tools
# =============================================================================
hdr "Installing Go security tools"

install_go_tool() {
    local name="$1"
    local pkg="$2"
    if command -v "$name" &>/dev/null; then
        ok "  $name already installed"
    else
        info "  Installing $name …"
        go install "$pkg" 2>/dev/null && ok "  $name installed" || warn "  Failed to install $name (check Go path)"
    fi
}

install_go_tool "nuclei"      "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
install_go_tool "subfinder"   "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
install_go_tool "httpx"       "github.com/projectdiscovery/httpx/cmd/httpx@latest"
install_go_tool "dnsx"        "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
install_go_tool "naabu"       "github.com/projectdiscovery/naabu/cmd/naabu@latest"
install_go_tool "katana"      "github.com/projectdiscovery/katana/cmd/katana@latest"
install_go_tool "amass"       "github.com/owasp-amass/amass/v4/...@master"
install_go_tool "gitleaks"    "github.com/gitleaks/gitleaks/v8@latest"
install_go_tool "ffuf"        "github.com/ffuf/ffuf/v2@latest"
install_go_tool "gobuster"    "github.com/OJ/gobuster/v3@latest"

# Copy go bins to /usr/local/bin for system-wide access
if [[ -d "$GOPATH/bin" ]]; then
    cp -n "$GOPATH/bin/"* /usr/local/bin/ 2>/dev/null || true
    ok "Go binaries linked to /usr/local/bin"
fi

# Update nuclei templates
if command -v nuclei &>/dev/null; then
    info "Updating nuclei templates …"
    nuclei -update-templates -silent 2>/dev/null && ok "Nuclei templates updated" || warn "Nuclei template update failed (run manually: nuclei -update-templates)"
fi

# =============================================================================
#  6. Git-cloned tools
# =============================================================================
hdr "Cloning security tool repositories"

clone_or_update() {
    local name="$1"
    local repo="$2"
    local dest="$3"
    if [[ -d "$dest/.git" ]]; then
        info "  Updating $name …"
        git -C "$dest" pull -q && ok "  $name updated"
    else
        info "  Cloning $name …"
        git clone -q "$repo" "$dest" && ok "  $name cloned to $dest"
    fi
}

# Sublist3r
clone_or_update "Sublist3r" \
    "https://github.com/aboul3la/Sublist3r.git" \
    "$TOOL_DIR/Sublist3r"
pip3 install -q -r "$TOOL_DIR/Sublist3r/requirements.txt" 2>/dev/null || true
ln -sf "$TOOL_DIR/Sublist3r/sublist3r.py" /usr/local/bin/sublist3r 2>/dev/null || true

# XSStrike
clone_or_update "XSStrike" \
    "https://github.com/s0md3v/XSStrike.git" \
    "$TOOL_DIR/XSStrike"
pip3 install -q -r "$TOOL_DIR/XSStrike/requirements.txt" 2>/dev/null || true
ln -sf "$TOOL_DIR/XSStrike/xsstrike.py" /usr/local/bin/xsstrike 2>/dev/null || true

# testssl.sh
clone_or_update "testssl.sh" \
    "https://github.com/drwetter/testssl.sh.git" \
    "$TOOL_DIR/testssl.sh"
chmod +x "$TOOL_DIR/testssl.sh/testssl.sh"
ln -sf "$TOOL_DIR/testssl.sh/testssl.sh" /usr/local/bin/testssl.sh 2>/dev/null || true

# Pacu (AWS exploitation framework)
clone_or_update "Pacu" \
    "https://github.com/RhinoSecurityLabs/pacu.git" \
    "$TOOL_DIR/pacu"
pip3 install -q -r "$TOOL_DIR/pacu/requirements.txt" 2>/dev/null || true
cat > /usr/local/bin/pacu <<'PACU_WRAPPER'
#!/bin/bash
cd /opt/pacu && python3 cli.py "$@"
PACU_WRAPPER
chmod +x /usr/local/bin/pacu

# jwt_tool
clone_or_update "jwt_tool" \
    "https://github.com/ticarpi/jwt_tool.git" \
    "$TOOL_DIR/jwt_tool"
pip3 install -q -r "$TOOL_DIR/jwt_tool/requirements.txt" 2>/dev/null || true
ln -sf "$TOOL_DIR/jwt_tool/jwt_tool.py" /usr/local/bin/jwt_tool 2>/dev/null || true
chmod +x "$TOOL_DIR/jwt_tool/jwt_tool.py"

# ssh-audit
clone_or_update "ssh-audit" \
    "https://github.com/jtesta/ssh-audit.git" \
    "$TOOL_DIR/ssh-audit"
pip3 install -q -r "$TOOL_DIR/ssh-audit/requirements.txt" 2>/dev/null || true
ln -sf "$TOOL_DIR/ssh-audit/src/ssh_audit/ssh_audit.py" /usr/local/bin/ssh-audit 2>/dev/null || true

# TruffleHog v3 (binary release, faster than pip)
if ! command -v trufflehog &>/dev/null; then
    info "  Installing TruffleHog v3 …"
    curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin 2>/dev/null \
        && ok "  TruffleHog installed" || warn "  TruffleHog install failed (pip version may be used)"
else
    ok "  TruffleHog already installed"
fi

# SecLists wordlists (large — optional but highly recommended)
WORDLIST_DIR="/usr/share/wordlists"
mkdir -p "$WORDLIST_DIR"
if [[ ! -d "$WORDLIST_DIR/SecLists" ]]; then
    info "  Cloning SecLists (~1.5 GB) …"
    git clone -q --depth 1 "https://github.com/danielmiessler/SecLists.git" "$WORDLIST_DIR/SecLists" \
        && ok "  SecLists cloned to $WORDLIST_DIR/SecLists" \
        || warn "  SecLists clone failed — run manually if needed"
else
    ok "  SecLists already present"
fi

# =============================================================================
#  7. AWS CLI v2 upgrade (replaces apt aws-cli v1 if needed)
# =============================================================================
hdr "Checking AWS CLI version"

AWS_VER=$(aws --version 2>&1 | grep -oP 'aws-cli/\K[0-9.]+' || echo "0")
AWS_MAJOR=$(echo "$AWS_VER" | cut -d. -f1)

if [[ "$AWS_MAJOR" -lt 2 ]]; then
    info "Upgrading to AWS CLI v2 …"
    ARCH=$(dpkg --print-architecture)
    if [[ "$ARCH" == "arm64" ]]; then
        AWS_URL="https://awscli.amazonaws.com/awscli-exe-linux-aarch64.zip"
    else
        AWS_URL="https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip"
    fi
    wget -q "$AWS_URL" -O /tmp/awscliv2.zip
    unzip -q /tmp/awscliv2.zip -d /tmp/aws-install
    /tmp/aws-install/aws/install --update -b /usr/local/bin -i /usr/local/aws-cli 2>/dev/null
    rm -rf /tmp/awscliv2.zip /tmp/aws-install
    ok "AWS CLI v2 installed"
else
    ok "AWS CLI v2 already installed (${AWS_VER})"
fi

# =============================================================================
#  8. trivy — container / IaC vulnerability scanner
# =============================================================================
hdr "Installing Trivy"
if ! command -v trivy &>/dev/null; then
    wget -qO- "https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh" | sh -s -- -b /usr/local/bin
    ok "Trivy installed"
else
    ok "Trivy already installed ($(trivy --version 2>/dev/null | head -1))"
fi

# =============================================================================
#  9. Make nspect.py executable + global symlink
# =============================================================================
hdr "Finalising nspect installation"

chmod +x "$NSPECT_DIR/nspect.py"

# Create /usr/local/bin/nspect wrapper
cat > /usr/local/bin/nspect <<WRAPPER
#!/usr/bin/env bash
exec python3 "$NSPECT_DIR/nspect.py" "\$@"
WRAPPER
chmod +x /usr/local/bin/nspect
ok "nspect command installed → /usr/local/bin/nspect"

# =============================================================================
#  10. Quick sanity check
# =============================================================================
hdr "Tool verification"

TOOLS_CHECK=(
    nmap sqlmap nikto gobuster ffuf hydra sslscan openssl curl wget
    aws nuclei amass subfinder httpx gitleaks trufflehog trivy
    sublist3r xsstrike testssl.sh jwt_tool ssh-audit pacu
)

MISSING=()
for t in "${TOOLS_CHECK[@]}"; do
    if command -v "$t" &>/dev/null; then
        ok "  ✓ $t"
    else
        warn "  ✗ $t  (not found in PATH)"
        MISSING+=("$t")
    fi
done

# =============================================================================
#  Summary
# =============================================================================
echo ""
echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════════════╗${RST}"
echo -e "${BOLD}${GREEN}║         nspect v2.0 — Setup Complete                ║${RST}"
echo -e "${BOLD}${GREEN}╚══════════════════════════════════════════════════════╝${RST}"
echo ""

if [[ ${#MISSING[@]} -gt 0 ]]; then
    warn "The following tools were not found after install (may need manual setup):"
    for t in "${MISSING[@]}"; do echo "    - $t"; done
    echo ""
fi

echo -e "${BOLD}Usage examples:${RST}"
echo "  nspect -t target.com                          # FDA compliance scan (default)"
echo "  nspect -t target.com --mode quick             # 15-minute fast scan"
echo "  nspect -t target.com --mode deep -y           # Full deep pentest"
echo "  nspect -t target.com --mode cloud             # AWS cloud audit"
echo "  nspect -t target.com --mode exploit -y        # Active exploitation"
echo "  nspect -t target.com --tasks recon,web        # Task group shortcuts"
echo "  nspect -t target.com --tasks 2.4,3.2,4.5 \\   # Specific tasks with auth"
echo "         --token 'eyJ...' --cookie 'sess=abc'"
echo "  nspect -t target.com --interactive            # Interactive TUI"
echo ""
echo -e "${CYAN}Reload shell to pick up Go bin PATH:  source /etc/profile.d/golang.sh${RST}"
echo ""
