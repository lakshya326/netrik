#!/usr/bin/env bash
#
# install.sh — first-run bootstrap for netpentest.
# Installs the full tool suite + a Python venv, updates & CURATES nuclei
# templates (dropping printer/DoS/noisy templates), writes env.sh, and marks
# the install complete so run.sh does not repeat this.
#
# Cross-platform: Homebrew (macOS) or apt/dnf/yum/pacman (Linux). Best-effort:
# tools that fail to install are reported; their modules are skipped + noted.
#
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV="$HERE/.venv"
TOOLS="$HERE/.tools"
TMPDIR_NP="$HERE/.tmp"
ENV_FILE="$HERE/env.sh"
MARKER="$HERE/.installed"
NUCLEI_SRC="$HOME/nuclei-templates"
NUCLEI_CURATED="$HERE/nuclei-templates/curated"

GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'; RED=$'\033[0;31m'; BLUE=$'\033[0;34m'; NC=$'\033[0m'
ok()   { echo "${GREEN}[+]${NC} $*"; }
info() { echo "${BLUE}[i]${NC} $*"; }
warn() { echo "${YELLOW}[!]${NC} $*"; }
err()  { echo "${RED}[x]${NC} $*"; }

[ "${1:-}" = "--force" ] && rm -f "$MARKER"
mkdir -p "$TOOLS" "$TMPDIR_NP"
MISSING=()

# --------------------------------------------------------------------------- #
# Package manager detection
# --------------------------------------------------------------------------- #
OS="$(uname -s)"; PKG=""
if [ "$OS" = "Darwin" ]; then
    command -v brew >/dev/null 2>&1 && PKG="brew" || { err "Install Homebrew (brew.sh) then re-run."; exit 1; }
elif command -v apt-get >/dev/null 2>&1; then PKG="apt"
elif command -v dnf >/dev/null 2>&1; then PKG="dnf"
elif command -v yum >/dev/null 2>&1; then PKG="yum"
elif command -v pacman >/dev/null 2>&1; then PKG="pacman"
else warn "No known package manager; only the Python venv will be set up."; fi
info "OS=$OS  package-manager=${PKG:-none}"

pkg_install() {  # pkg_install <brew> <apt> [dnf/yum] [pacman]
    local brewn="$1" aptn="$2" dnfn="${3:-$2}" pacn="${4:-$2}"
    case "$PKG" in
        brew)   brew list "$brewn" >/dev/null 2>&1 || brew install "$brewn" >/dev/null 2>&1 ;;
        apt)    sudo apt-get install -y "$aptn" >/dev/null 2>&1 ;;
        dnf)    sudo dnf install -y "$dnfn" >/dev/null 2>&1 ;;
        yum)    sudo yum install -y "$dnfn" >/dev/null 2>&1 ;;
        pacman) sudo pacman -S --noconfirm "$pacn" >/dev/null 2>&1 ;;
        *)      return 1 ;;
    esac
}
have() { command -v "$1" >/dev/null 2>&1; }

[ "$PKG" = "apt" ] && { info "apt update..."; sudo apt-get update -y >/dev/null 2>&1; }

# --------------------------------------------------------------------------- #
# Core system tools
# --------------------------------------------------------------------------- #
info "Installing core scanners & service clients (may take several minutes)..."
#           brew            apt               dnf/yum            pacman
pkg_install nmap            nmap              nmap              nmap            || MISSING+=(nmap)
pkg_install samba           smbclient         samba-client      smbclient       || MISSING+=(smbclient)
pkg_install hydra           hydra             hydra             hydra           || MISSING+=(hydra)
pkg_install nbtscan         nbtscan           nbtscan           nbtscan         || MISSING+=(nbtscan)
pkg_install onesixtyone     onesixtyone       onesixtyone       onesixtyone     || MISSING+=(onesixtyone)
pkg_install net-snmp        snmp              net-snmp-utils    net-snmp        || MISSING+=(snmpwalk)
pkg_install openldap        ldap-utils        openldap-clients  openldap        || MISSING+=(ldapsearch)
pkg_install redis           redis-tools       redis             redis           || MISSING+=(redis-cli)
pkg_install tcpdump         tcpdump           tcpdump           tcpdump         || MISSING+=(tcpdump)
pkg_install rpcbind         rpcbind           rpcbind           rpcbind         || true
pkg_install ipmitool        ipmitool          ipmitool          ipmitool        || true
pkg_install nikto           nikto             nikto             nikto           || true
pkg_install ffuf            ffuf              ffuf              ffuf            || MISSING+=(ffuf)
pkg_install feroxbuster     feroxbuster       feroxbuster       feroxbuster     || true
pkg_install nuclei          nuclei            nuclei            nuclei          || MISSING+=(nuclei)
pkg_install seclists        seclists          seclists          seclists        || true

# macOS: NFS showmount is built-in; Linux needs nfs-common.
case "$PKG" in
    apt)     sudo apt-get install -y nfs-common >/dev/null 2>&1 || true ;;
    dnf|yum) sudo "$PKG" install -y nfs-utils >/dev/null 2>&1 || true ;;
esac
# postgres client (psql)
case "$PKG" in
    brew)    brew list libpq >/dev/null 2>&1 || brew install libpq >/dev/null 2>&1 || true ;;
    apt)     sudo apt-get install -y postgresql-client >/dev/null 2>&1 || true ;;
    dnf|yum) sudo "$PKG" install -y postgresql >/dev/null 2>&1 || true ;;
    pacman)  sudo pacman -S --noconfirm postgresql-libs >/dev/null 2>&1 || true ;;
esac

# --------------------------------------------------------------------------- #
# Go-based fallback for nuclei/ffuf/feroxbuster if still missing and Go present
# --------------------------------------------------------------------------- #
if have go; then
    export GOBIN="$TOOLS/gobin"; mkdir -p "$GOBIN"
    have nuclei      || { info "go install nuclei...";  GOBIN="$GOBIN" go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest >/dev/null 2>&1 || true; }
    have ffuf        || { info "go install ffuf...";    GOBIN="$GOBIN" go install github.com/ffuf/ffuf/v2@latest >/dev/null 2>&1 || true; }
    have kerbrute    || { info "go install kerbrute..."; GOBIN="$GOBIN" go install github.com/ropnop/kerbrute@latest >/dev/null 2>&1 || true; }
    # Build the bundled netrik-scan fast port scanner.
    if [ -f "$HERE/go/netrik-scan/main.go" ]; then
        info "Building netrik-scan (Go fast port scanner)..."
        if (cd "$HERE/go/netrik-scan" && go build -o "$HERE/go/netrik-scan/netrik-scan" . ); then
            cp -f "$HERE/go/netrik-scan/netrik-scan" "$GOBIN/netrik-scan" 2>/dev/null || true
            ok "netrik-scan built (-> go/netrik-scan/netrik-scan and on PATH)"
        else
            warn "netrik-scan build failed; discovery falls back to nmap"
        fi
    fi
fi

# --------------------------------------------------------------------------- #
# Python venv + packages (rich, pyyaml, defusedxml, ssh-audit, impacket,
# enum4linux-ng, smbmap, mitm6)
# --------------------------------------------------------------------------- #
info "Creating Python venv at $VENV ..."
python3 -m venv "$VENV" || { err "venv creation failed"; exit 1; }
# shellcheck disable=SC1091
source "$VENV/bin/activate"
python -m pip install --quiet --upgrade pip wheel setuptools
info "Installing Python packages..."
python -m pip install --quiet -r "$HERE/requirements.txt" || warn "some pip packages failed"
python -m pip install --quiet mitm6 || warn "mitm6 install failed (IPv6 checks limited)"
python -c "import flask" 2>/dev/null || python -m pip install --quiet Flask || warn "Flask install failed (web dashboard unavailable)"
deactivate

# --------------------------------------------------------------------------- #
# Responder (LLMNR/NBT-NS/mDNS analyze-mode) — git clone, wrapper on PATH
# --------------------------------------------------------------------------- #
if [ ! -d "$TOOLS/Responder" ]; then
    info "Cloning Responder (used in ANALYZE/validation mode only)..."
    git clone --depth 1 https://github.com/lgandx/Responder "$TOOLS/Responder" >/dev/null 2>&1 \
        || warn "Responder clone failed (LLMNR validation limited)"
fi
if [ -f "$TOOLS/Responder/Responder.py" ]; then
    mkdir -p "$TOOLS/gobin"
    cat > "$TOOLS/gobin/responder" <<EOF
#!/usr/bin/env bash
exec python3 "$TOOLS/Responder/Responder.py" "\$@"
EOF
    chmod +x "$TOOLS/gobin/responder"
fi

# --------------------------------------------------------------------------- #
# Nuclei templates: update, then CURATE (drop printer/DoS/noisy templates)
# --------------------------------------------------------------------------- #
if have nuclei || [ -x "$TOOLS/gobin/nuclei" ]; then
    NUCLEI_BIN="$(command -v nuclei || echo "$TOOLS/gobin/nuclei")"
    info "Updating nuclei templates (source store)..."
    "$NUCLEI_BIN" -update-templates -disable-update-check >/dev/null 2>&1 || \
        warn "nuclei template update failed (offline?)"
    if [ -d "$NUCLEI_SRC" ]; then
        info "Curating templates -> $NUCLEI_CURATED (removing printer/DoS/fuzz/noise)..."
        "$VENV/bin/python" "$HERE/tools/curate_nuclei_templates.py" \
            --src "$NUCLEI_SRC" --dest "$NUCLEI_CURATED" \
            --custom "$HERE/nuclei-templates/custom" || warn "curation step failed"
    else
        warn "nuclei template store not found at $NUCLEI_SRC; curated set not built."
    fi
fi

# --------------------------------------------------------------------------- #
# Detect a good SecLists wordlist for dir-fuzzing (optional upgrade)
# --------------------------------------------------------------------------- #
SECLIST_HINT=""
for p in /opt/homebrew/share/seclists /usr/share/seclists /opt/homebrew/share/SecLists; do
    if [ -f "$p/Discovery/Web-Content/raft-small-words.txt" ]; then
        SECLIST_HINT="$p/Discovery/Web-Content/raft-small-words.txt"; break
    fi
done

# --------------------------------------------------------------------------- #
# env.sh
# --------------------------------------------------------------------------- #
info "Writing $ENV_FILE ..."
cat > "$ENV_FILE" <<EOF
# Auto-generated by install.sh — environment for netpentest.
export NETPENTEST_HOME="$HERE"
export NETPENTEST_VENV="$VENV"
export NETPENTEST_TMP="$TMPDIR_NP"
export NETPENTEST_CONFIG="$HERE/config/settings.yaml"
export NETPENTEST_CREDS="$HERE/config/creds"
export NETPENTEST_SECLIST="${SECLIST_HINT}"
export PATH="$VENV/bin:$TOOLS/gobin:\$PATH"
[ -d "/opt/homebrew/opt/libpq/bin" ] && export PATH="/opt/homebrew/opt/libpq/bin:\$PATH"
[ -d "/usr/local/opt/libpq/bin" ] && export PATH="/usr/local/opt/libpq/bin:\$PATH"
EOF

# --------------------------------------------------------------------------- #
# Summary
# --------------------------------------------------------------------------- #
echo
[ -n "$SECLIST_HINT" ] && info "SecLists found: point config.dirfuzz_wordlist at \$NETPENTEST_SECLIST for deeper fuzzing."
if [ ${#MISSING[@]} -eq 0 ]; then
    ok "All core tools installed."
else
    warn "Could not auto-install: ${MISSING[*]} — related modules will be skipped + noted."
fi
touch "$MARKER"
ok "Bootstrap complete. Environment in env.sh."
info "Run:  ./run.sh -i <scan.gnmap>"
