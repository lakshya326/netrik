# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# Netrik — "See Beyond the Network"
# Internal-network SERVICE penetration-testing framework, by Harsh Bothra
# (harsh-bothra).  https://github.com/harsh-bothra/netrik   —   MIT License
#
# AUTHORIZED USE ONLY. Netrik performs detection/validation only (safe Nmap
# NSE + read-only protocol queries). Run it exclusively against systems you
# own or are explicitly contracted to test.
#
# This image bundles the core apt tooling the modules invoke, builds the Go
# fast scanner, and creates the Python venv. A few extras are NOT baked in and
# are fetched/updated at RUNTIME (network required):
#   * nuclei templates — curated by ./install.sh / `--curate-nuclei`
#   * Responder        — used by the passive network checks (`--net-attacks`)
# nuclei/feroxbuster and similar optional binaries are likewise pulled at
# runtime; the modules that need a missing tool are skipped and noted.
#
# Build:  docker build -t netrik .
# Usage:  docker run --rm -v "$PWD:/data" netrik -i /data/scan.gnmap
#         docker run --rm -p 127.0.0.1:8650:8650 netrik serve --host 0.0.0.0
# Passive network checks need host networking + privileges, e.g.:
#         docker run --rm --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
#                    netrik -i /data/scan.gnmap --net-attacks -I eth0
# ---------------------------------------------------------------------------
FROM ubuntu:24.04

LABEL org.opencontainers.image.title="Netrik" \
      org.opencontainers.image.description="Internal-network service pentest framework (authorized use only)" \
      org.opencontainers.image.authors="Harsh Bothra <hbothra22@gmail.com>" \
      org.opencontainers.image.source="https://github.com/harsh-bothra/netrik" \
      org.opencontainers.image.licenses="MIT"

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONUNBUFFERED=1 \
    NETPENTEST_HOME=/opt/netrik \
    GOTOOLCHAIN=local \
    PATH=/opt/netrik/.venv/bin:/usr/lib/go/bin:$PATH

# --------------------------------------------------------------------------- #
# Core apt tooling used by the modules + toolchain to build the Go scanner and
# the Python venv. ffuf is installed best-effort ("if available" in the repos).
# --------------------------------------------------------------------------- #
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates \
        nmap \
        smbclient \
        hydra \
        nbtscan \
        onesixtyone \
        snmp \
        ldap-utils \
        redis-tools \
        tcpdump \
        nfs-common \
        postgresql-client \
        git \
        curl \
        python3 \
        python3-venv \
        python3-pip \
        golang \
 && (apt-get install -y --no-install-recommends ffuf \
        || echo "[i] ffuf not available via apt — install ffuf/feroxbuster at runtime if directory fuzzing is needed") \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/netrik

# --------------------------------------------------------------------------- #
# Python venv from requirements.txt (own layer for build-cache friendliness).
# rich, PyYAML, defusedxml, Flask + the pip-packaged tooling (ssh-audit,
# impacket, enum4linux-ng, smbmap) all land in /opt/netrik/.venv.
# --------------------------------------------------------------------------- #
COPY requirements.txt ./
RUN python3 -m venv /opt/netrik/.venv \
 && /opt/netrik/.venv/bin/pip install --upgrade pip \
 && /opt/netrik/.venv/bin/pip install -r requirements.txt

# --------------------------------------------------------------------------- #
# Application source + build the Go fast scanner (go/netrik-scan/netrik-scan).
# Touch the .installed marker so run.sh skips the interactive first-run
# bootstrap and uses the venv/apt tooling already present in the image.
# --------------------------------------------------------------------------- #
COPY . .
RUN cd /opt/netrik/go/netrik-scan \
 && go build -trimpath -o netrik-scan . \
 && cd /opt/netrik \
 && chmod +x netrik run.sh install.sh \
 && touch /opt/netrik/.installed

# Detection/validation only — never destructive. See SAFETY MODEL in README.
ENTRYPOINT ["./netrik"]
CMD ["--help"]
