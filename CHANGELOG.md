# Changelog

All notable changes to Netrik will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-07-11

Initial public release of **Netrik** — "See Beyond the Network" — an
internal-network service penetration-testing framework for authorized
engagements. Detection and validation only: safe Nmap NSE scripts and
read-only protocol queries, no exploit payloads, nothing destructive.

### Added

- **Nmap-file-driven testing engine.** Feed Netrik an Nmap results file
  (`.gnmap`/`.nmap`/`.xml`); it parses open services into `Service` objects,
  maps each `ip:port` to the module(s) that handle it, dispatches per-service
  test modules to the hosts running each service, and writes a detailed
  findings report. Run via `./run.sh -i scan.gnmap` or the `./netrik` wrapper.
- **65 detection-only modules across 50+ ports/services**, auto-discovered from
  `modules/*.py` — adding a module is just dropping in a new file. Coverage
  spans the common internal-network service categories, including web/HTTP(S),
  SMB/NetBIOS and Windows/AD services, databases, remote-access and
  remote-management services, mail, DNS, directory (LDAP), file transfer,
  network/SNMP, virtualization and container/orchestration endpoints, and
  ICS/printer services (queried read-only, never written to).
- **Concurrent execution.** Default in-process thread pool for module runs,
  with a live `rich` status board showing running/done/error state.
- **`--agents N` process pool.** Optionally run modules across N isolated
  worker processes via a spawn pool for stronger isolation.
- **Curated nuclei pass.** An optional nuclei run limited to a curated template
  set that drops printer, DoS, and other noisy templates.
- **Directory fuzzing.** Optional web content discovery via ffuf/feroxbuster.
- **Passive network checks.** LLMNR/NBT-NS/mDNS and IPv6 validation-only
  modules run under `--net-attacks -I <iface>`; they observe and validate
  (Responder `-A`, `tcpdump`) and never poison or answer.
- **Opt-in credential testing.** Enabled with `--creds`, using tiny wordlists
  and low thread counts, with the operator confirming the lockout policy.
- **Go fast port scanner + discovery.** A small Go scanner (`go/netrik-scan`)
  and the `./netrik discover <targets> [ports]` verb for quick host/port
  discovery.
- **GNU screen session persistence.** Long-running scans can be managed as
  detached sessions via `./netrik screen`/`sessions`/`attach`/`logs`/`stop`.
- **Flask web dashboard.** Launched with `./run.sh serve` (or `./netrik serve`)
  on `127.0.0.1:8650`; provides workspaces, filterable services and findings, a
  PoC report, and a 7-section client report.
- **Opt-in multi-provider AI advisor.** Enabled with `--ai`/`--ai-only` or from
  the dashboard, supporting Claude, OpenAI, and OpenAI-compatible providers
  (`--ai-provider`); a local OpenAI-compatible endpoint keeps scan data
  on-prem, and the API key is never stored or logged.
- **Structured findings and reports.** `core/reporter.py` merges findings and
  writes `reports/<timestamp>/report.md` and `findings.json`. Each finding
  includes Title, Description, CWE, CVSS v3.1 (score + vector), Steps to
  Reproduce, Impact, Remediation, Evidence, References, and Status
  (Confirmed/Suspected), with severity derived from the CVSS score.

[Unreleased]: https://github.com/harsh-bothra/netrik/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/harsh-bothra/netrik/releases/tag/v0.1.0
