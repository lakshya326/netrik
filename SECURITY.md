# Security Policy

Netrik — *See Beyond the Network* — is an internal-network **service** penetration-testing framework for **authorized** engagements. This document covers two things:

1. **[Responsible & authorized use](#1-responsible--authorized-use)** — the rules and built-in safety guarantees for running Netrik.
2. **[Reporting a vulnerability in Netrik itself](#2-reporting-a-vulnerability-in-netrik)** — how to privately disclose a security bug in the tool.

---

## 1. Responsible & Authorized Use

Netrik is **offensive security tooling**. It parses an Nmap results file, dispatches per-service test modules against the hosts running each service, and writes a findings report. Used against systems you do not control, that activity can be unlawful.

### Authorization is mandatory

- **Only run Netrik against assets you own or are explicitly authorized to test.**
- Authorization must be **written** and must define the **scope** (in-scope hosts, ports, networks, and time window) before you run a single module.
- Keep your scan input, module selection, and CLI flags within that written scope. Use `--exclude-hosts`, `--only-ports`, and `-m/--modules` to stay inside the boundaries you were granted.
- You are responsible for complying with all applicable laws, contracts, and rules of engagement. The authors accept no liability for misuse. See [`LICENSE`](LICENSE) (MIT) for the warranty disclaimer.

### Built-in safety guarantees

Netrik is designed to be safe to run inside a production internal network. These guarantees are enforced across the engine and every module:

- **Detection / validation only.** Modules use safe Nmap NSE scripts and read-only protocol queries. Netrik does **not** ship or fire exploit payloads.
- **Never destructive.** No denial-of-service, no state-changing writes (e.g. no `snmpset`, `CONFIG SET`, `DROP`/`INSERT`, container create/exec, printer print jobs, or ICS/OT writes).
- **Passive network checks.** The network-scope checks (LLMNR / NBT-NS / mDNS and IPv6, via `--net-attacks -I <iface>`) are **validation-only** — they observe with tools such as Responder in analyze mode (`-A`) and `tcpdump`. They never poison, answer, or spoof traffic.
- **Curated, non-noisy nuclei pass.** The optional nuclei stage runs **only** a curated template set and drops printer/DoS/noisy templates. Disable it entirely with `--no-nuclei`.
- **Opt-in credential testing.** Credential checks run **only** with `--creds`, using tiny wordlists and low thread counts. Confirm the target's account-lockout policy before enabling them.
- **Opt-in AI advisor with a data-egress note.** The AI advisor is off by default and runs only with `--ai` / `--ai-only` (or from the dashboard). **For hosted providers (`--ai-provider claude|openai`), it sends engagement data — IPs, ports, banners, and finding text — to a third party.** To keep data on-prem, use a local `openai-compatible` endpoint via `--ai-provider openai-compatible --ai-base-url <url>`. The API key is never stored or logged.

### Operator responsibilities

- Treat generated reports (`reports/<timestamp>/report.md`, `findings.json`) and workspace data as **sensitive** — they contain host, service, and vulnerability detail. Store and transmit them accordingly.
- The web dashboard (`./run.sh serve`) binds to `127.0.0.1:8650` (localhost). Do not expose it to untrusted networks without appropriate access controls in front of it.
- Review `--dry-run` / `--list-modules` output when you need to confirm exactly what will run before touching a target.

---

## 2. Reporting a Vulnerability in Netrik

This section is about security bugs **in Netrik itself** (the framework, engine, modules, web dashboard, Go scanner, or installers) — not vulnerabilities you discover in a target during an engagement.

We take the security of Netrik seriously and appreciate responsible disclosure.

### Please do NOT open a public GitHub issue for security bugs.

Report privately through either channel:

- **Email:** [hbothra22@gmail.com](mailto:hbothra22@gmail.com)
- **GitHub Private Security Advisory:** open a draft advisory at
  `https://github.com/harsh-bothra/netrik/security/advisories/new`
  (repository → **Security** → **Advisories** → **Report a vulnerability**).

### What to include

A good report helps us triage and fix quickly. Where possible, please include:

- A clear description of the issue and its security impact.
- The affected component and version (e.g. `core/`, a `modules/*.py` module, the `web/` dashboard, `go/netrik-scan`, `install.sh`).
- The Netrik version or commit, plus OS and Python version (Netrik targets Python 3.9+).
- Step-by-step reproduction instructions, including the exact command line and any config (`config/settings.yaml`) or input (e.g. a sanitized `.gnmap`/`.xml`) needed.
- A proof of concept, logs, or screenshots if available.
- Any known workaround or suggested remediation.

Please report responsibly: do not exfiltrate data, pivot, or run the issue against third parties, and give us reasonable time to remediate before any public disclosure.

### Response targets

| Stage | Target |
| --- | --- |
| Acknowledge receipt of your report | Within **72 hours** |
| Initial assessment & triage | Within **7 days** |
| Progress updates | At least every **7 days** until resolved |
| Fix or mitigation for confirmed issues | As soon as practical, prioritized by severity |

We will keep you informed through the process and credit you in the release notes / advisory when a fix ships, unless you prefer to remain anonymous.

> **Note:** Netrik does **not** operate a bug bounty or offer monetary rewards. Disclosure is on a good-faith, best-effort basis.

### Supported Versions

Security fixes are provided for the versions below.

| Version | Supported |
| --- | --- |
| 0.1.x   | :white_check_mark: |
| < 0.1   | :x: |

Please upgrade to the latest `0.1.x` release before reporting, and confirm the issue still reproduces there.

---

*Maintainer: Harsh Bothra ([@harsh-bothra](https://github.com/harsh-bothra) · [hbothra22@gmail.com](mailto:hbothra22@gmail.com)). Licensed under MIT.*
