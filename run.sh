#!/usr/bin/env bash
#
# run.sh — entry point for netpentest.
# On first run it bootstraps all tooling (install.sh). Afterwards it sources the
# generated environment and launches the orchestrator.
#
#   ./run.sh -i scan.gnmap
#   ./run.sh -i scan.nmap --modules ftp,ssh,smb --threads 12
#   ./run.sh --list-modules
#   ./run.sh --reinstall            # force re-bootstrap
#
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export NETPENTEST_HOME="$HERE"
MARKER="$HERE/.installed"

if [ "${1:-}" = "--reinstall" ]; then
    bash "$HERE/install.sh" --force || exit 1
    shift
fi

# First-run bootstrap.
if [ ! -f "$MARKER" ]; then
    echo "[i] First run detected — bootstrapping tools and environment..."
    bash "$HERE/install.sh" || { echo "[x] Bootstrap failed."; exit 1; }
fi

# Load environment (venv on PATH, config paths, etc.).
if [ -f "$HERE/env.sh" ]; then
    # shellcheck disable=SC1091
    source "$HERE/env.sh"
fi

# Prefer the venv python if it exists.
PY="python3"
[ -x "$HERE/.venv/bin/python" ] && PY="$HERE/.venv/bin/python"

# Subcommand: `serve` / `web` launches the dashboard instead of a CLI scan.
if [ "${1:-}" = "serve" ] || [ "${1:-}" = "web" ]; then
    shift
    exec "$PY" "$HERE/web/app.py" "$@"
fi

exec "$PY" "$HERE/netpentest.py" "$@"
