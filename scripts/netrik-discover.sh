#!/usr/bin/env bash
#
# netrik-discover.sh — fast target discovery wrapper for the Netrik engine.
#
# Turns a set of targets into a greppable Nmap (.gnmap) file that Netrik
# consumes (`./netrik -i <OUT>`), picking the FASTEST scanner available on
# the box, in this priority order:
#
#   1. netrik-scan   (Netrik's own Go scanner — fastest, no root needed)
#   2. masscan       (very fast, needs root / cap_net_raw)
#   3. nmap          (ubiquitous fallback; run in parallel chunks)
#
# Every path emits the same greppable ".gnmap" format the parser in
# core/parser.py understands (`Host: <ip> (<name>)\tPorts: <p>/open/tcp//...`).
#
# Usage:
#   netrik-discover.sh <targets> [ports] [outfile]
#
#   <targets>  CIDR (10.0.0.0/24), comma-list (10.0.0.1,10.0.0.2),
#              or @file (one target per line).
#   [ports]    Port spec, passed through. Default: "top".
#                "top"  -> top 1000 ports
#                "all"  -> every port (1-65535)
#                <spec> -> literal spec, e.g. "22,80,443" or "1-1024"
#   [outfile]  Output .gnmap path.
#              Default: <ROOT>/reports/discover-<timestamp>.gnmap
#
# Example:
#   ./scripts/netrik-discover.sh 10.10.10.0/24 top
#   ./scripts/netrik-discover.sh @hosts.txt 22,80,443 /tmp/scan.gnmap
#   ./netrik -i /tmp/scan.gnmap        # feed the result into Netrik
#
set -euo pipefail

# ---------------------------------------------------------------------------
# Paths & constants
# ---------------------------------------------------------------------------
# Resolve the repo ROOT as the parent of this script's directory, so the
# script works no matter what the caller's working directory is.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

PROG="netrik-discover"
MASSCAN_RATE=1000        # packets/sec — sane default, tune for your network
NMAP_MAX_CHUNKS_CAP=16   # never spawn more parallel nmaps than this

# Scratch dir for materialised target lists + partial gnmaps; auto-cleaned.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/netrik-discover.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
log()  { printf '[%s] %s\n'      "$PROG" "$*" >&2; }
warn() { printf '[%s] WARN: %s\n' "$PROG" "$*" >&2; }
die()  { printf '[%s] ERROR: %s\n' "$PROG" "$*" >&2; exit 1; }

is_root() { [ "$(id -u)" -eq 0 ]; }

# Portable CPU count: nproc (Linux), sysctl hw.ncpu (macOS/BSD), else 4.
detect_ncpu() {
  if command -v nproc >/dev/null 2>&1; then
    nproc 2>/dev/null || echo 4
  elif command -v sysctl >/dev/null 2>&1 && sysctl -n hw.ncpu >/dev/null 2>&1; then
    sysctl -n hw.ncpu 2>/dev/null || echo 4
  else
    echo 4
  fi
}

usage() {
  sed -n '4,30p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-2}"
}

# ---------------------------------------------------------------------------
# Argument parsing / validation
# ---------------------------------------------------------------------------
[ "$#" -ge 1 ] || { warn "missing <targets>"; usage 2; }
case "${1:-}" in -h|--help|help) usage 0 ;; esac

TARGETS="$1"                          # raw targets arg (CIDR | comma-list | @file)
PORTS="${2:-top}"                     # port spec, default "top"
TS="$(date +%Y%m%d-%H%M%S)"           # timestamp for the default outfile
OUT="${3:-$ROOT/reports/discover-$TS.gnmap}"

[ -n "$TARGETS" ] || die "empty <targets>"

# If targets is an @file, validate it exists up front (used by masscan/nmap).
TARGET_FILE=""
if [ "${TARGETS#@}" != "$TARGETS" ]; then
  TARGET_FILE="${TARGETS#@}"
  [ -f "$TARGET_FILE" ] || die "target file not found: $TARGET_FILE"
  [ -s "$TARGET_FILE" ] || die "target file is empty: $TARGET_FILE"
fi

# Ensure the output directory exists.
OUT_DIR="$(dirname "$OUT")"
mkdir -p "$OUT_DIR" || die "cannot create output dir: $OUT_DIR"

# ---------------------------------------------------------------------------
# Materialise a normalised target list file (one target per line).
# Used by masscan (-iL) and nmap (-iL, plus parallel chunk splitting).
# CIDRs stay as a single line (the scanner expands them); comma-lists are
# exploded to one-per-line so nmap can chunk them across CPUs.
# ---------------------------------------------------------------------------
build_target_file() {
  local out="$WORK/targets.lst"
  if [ -n "$TARGET_FILE" ]; then
    # Copy the user's file, dropping blank lines and # comments.
    grep -vE '^[[:space:]]*(#|$)' "$TARGET_FILE" > "$out" || true
  else
    # Inline CIDR or comma-list -> split on commas, trim, drop blanks.
    printf '%s\n' "$TARGETS" \
      | tr ',' '\n' \
      | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' \
      | grep -v '^$' > "$out" || true
  fi
  [ -s "$out" ] || die "no usable targets parsed from: $TARGETS"
  printf '%s' "$out"
}

# Translate the shared PORTS spec into scanner-specific argv (as an array).
# Populates the global array named by $1.
#   top -> --top-ports 1000 ; all -> everything ; else -> -p <spec>
nmap_port_args() {   # -> NMAP_PORT_ARGS
  case "$PORTS" in
    top) NMAP_PORT_ARGS=(--top-ports 1000) ;;
    all) NMAP_PORT_ARGS=(-p-) ;;
    *)   NMAP_PORT_ARGS=(-p "$PORTS") ;;
  esac
}
masscan_port_args() {  # -> MASSCAN_PORT_ARGS
  case "$PORTS" in
    top) MASSCAN_PORT_ARGS=(--top-ports 1000) ;;
    all) MASSCAN_PORT_ARGS=(-p0-65535) ;;
    *)   MASSCAN_PORT_ARGS=(-p "$PORTS") ;;
  esac
}

# ---------------------------------------------------------------------------
# Scanner 1: netrik-scan (preferred — Netrik's own fast scanner)
# ---------------------------------------------------------------------------
find_netrik_scan() {
  if command -v netrik-scan >/dev/null 2>&1; then
    command -v netrik-scan
  elif [ -x "$ROOT/go/netrik-scan/netrik-scan" ]; then
    printf '%s' "$ROOT/go/netrik-scan/netrik-scan"
  elif [ -x /tmp/netrik-scan ]; then
    printf '%s' "/tmp/netrik-scan"
  else
    return 1
  fi
}

run_netrik_scan() {
  local bin="$1"
  log "using netrik-scan: $bin"
  # netrik-scan understands the raw targets spec (CIDR/comma-list/@file) itself.
  "$bin" -targets "$TARGETS" -ports "$PORTS" -oG "$OUT"
}

# ---------------------------------------------------------------------------
# Scanner 2: masscan (fast, needs root)
# ---------------------------------------------------------------------------
run_masscan() {
  local tfile="$1"
  local MASSCAN_PORT_ARGS
  masscan_port_args
  log "using masscan (rate=$MASSCAN_RATE) -> $OUT"
  if ! is_root; then
    warn "masscan generally needs root (or cap_net_raw); scan may fail without privileges."
    warn "re-run with sudo if you get a permissions error."
  fi
  masscan "${MASSCAN_PORT_ARGS[@]}" --rate "$MASSCAN_RATE" -iL "$tfile" -oG "$OUT"
}

# ---------------------------------------------------------------------------
# Scanner 3: nmap (fallback) — chunked in parallel across CPUs.
# ---------------------------------------------------------------------------
run_nmap() {
  local tfile="$1"
  local NMAP_PORT_ARGS
  nmap_port_args

  # SYN scan (-sS) needs root; fall back to TCP connect (-sT) otherwise.
  local scantype="-sS"
  if ! is_root; then
    scantype="-sT"
    log "not root: using TCP connect scan (-sT) instead of SYN (-sS)."
  fi

  local nhosts ncpu chunks
  nhosts="$(wc -l < "$tfile" | tr -d '[:space:]')"
  ncpu="$(detect_ncpu | tr -d '[:space:]')"
  [ "$ncpu" -ge 1 ] 2>/dev/null || ncpu=4
  [ "$ncpu" -le "$NMAP_MAX_CHUNKS_CAP" ] || ncpu="$NMAP_MAX_CHUNKS_CAP"

  # Only parallelise when it actually helps: >1 target line AND >1 CPU.
  # A single CIDR is one line, so it runs as a single (self-expanding) nmap.
  if [ "$nhosts" -le 1 ] || [ "$ncpu" -le 1 ]; then
    log "using nmap ($scantype, single job) over $nhosts target line(s) -> $OUT"
    nmap "$scantype" -Pn -T4 "${NMAP_PORT_ARGS[@]}" -iL "$tfile" -oG "$OUT"
    return
  fi

  chunks="$ncpu"
  [ "$chunks" -le "$nhosts" ] || chunks="$nhosts"
  # ceil(nhosts / chunks) lines per chunk
  local per=$(( (nhosts + chunks - 1) / chunks ))
  log "using nmap ($scantype) — splitting $nhosts targets into ~$chunks parallel chunks (~$per each)"

  # Split the target list into chunk files.
  split -l "$per" "$tfile" "$WORK/chunk." 2>/dev/null \
    || die "failed to split target list for parallel nmap"

  # Launch one background nmap per chunk, each writing its own partial gnmap.
  local pids="" parts="" i=0 c part
  for c in "$WORK"/chunk.*; do
    [ -f "$c" ] || continue
    part="$WORK/part.$i.gnmap"
    parts="$parts $part"
    nmap "$scantype" -Pn -T4 "${NMAP_PORT_ARGS[@]}" -iL "$c" -oG "$part" \
      >/dev/null 2>&1 &
    pids="$pids $!"
    i=$((i + 1))
  done

  # Wait for every chunk; note (but don't abort on) individual failures.
  local p rc=0
  for p in $pids; do
    wait "$p" || rc=1
  done
  [ "$rc" -eq 0 ] || warn "one or more nmap chunks exited non-zero; results may be partial."

  # Concatenate the partial gnmaps (that actually got written) into OUT.
  : > "$OUT"
  for part in $parts; do
    [ -f "$part" ] && cat "$part" >> "$OUT"
  done
}

# ---------------------------------------------------------------------------
# Main: pick the fastest available scanner and run it.
# ---------------------------------------------------------------------------
main() {
  local netrik_bin tfile

  if netrik_bin="$(find_netrik_scan)"; then
    run_netrik_scan "$netrik_bin"
  elif command -v masscan >/dev/null 2>&1; then
    tfile="$(build_target_file)"
    run_masscan "$tfile"
  elif command -v nmap >/dev/null 2>&1; then
    tfile="$(build_target_file)"
    run_nmap "$tfile"
  else
    die "no scanner found — install one of: netrik-scan, masscan, or nmap."
  fi

  # Sanity: make sure we produced something.
  [ -f "$OUT" ] || die "scan finished but no output file was written: $OUT"

  # Report result + how many live hosts we captured.
  local hosts
  hosts="$(grep -c 'Ports:' "$OUT" 2>/dev/null || echo 0)"
  log "discovery complete: $hosts host(s) with open ports"
  printf '\n[+] gnmap written: %s\n' "$OUT"
  printf '    Now run:  ./netrik -i %s\n' "$OUT"
}

main "$@"
