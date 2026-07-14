# Netrik Architecture

> **Netrik — _See Beyond the Network_**
>
> An internal-network **service** penetration-testing framework for **authorized** engagements.
> You feed it an Nmap results file; it parses the open services, dispatches per-service test
> modules to the hosts running each service, and writes a detailed findings report.

This document is the architecture overview for **contributors**. It explains how data flows
through the engine, what each top-level directory is responsible for, the lifecycle of a
module, the concurrency model, and how the web dashboard runs scans. If you are adding a
module, start with the [Module lifecycle](#module-lifecycle) and
[the module contract in `CONTRIBUTING`](#contributing-pointer).

---

## Table of contents

- [High-level data flow](#high-level-data-flow)
- [Per-directory responsibilities](#per-directory-responsibilities)
- [Module lifecycle](#module-lifecycle)
- [Concurrency model](#concurrency-model)
- [The web dashboard](#the-web-dashboard)
- [Side branches](#side-branches)
- [Safety model](#safety-model)
- [CONTRIBUTING pointer](#contributing-pointer)

---

## High-level data flow

The core pipeline is linear: an Nmap file becomes `Service` objects, services are matched to
modules, modules run concurrently and return `Finding` objects, and the reporter merges those
findings into Markdown + JSON. Around that spine sit optional **side branches** (curated
nuclei, directory fuzzing, passive network checks, the AI advisor) and the **web dashboard**,
which drives the same pipeline as a subprocess per workspace.

### Mermaid flowchart

```mermaid
flowchart TD
    A["Nmap results file<br/>.gnmap / .nmap / .xml"] --> B["core/parser.py<br/>parse open services"]
    B --> C["Service objects<br/>ip, port, proto, name,<br/>product, version, extrainfo, hostname"]
    C --> D["core/registry.py<br/>auto-discover modules,<br/>match each ip:port Service to module(s)"]

    D --> E{"Concurrency<br/>model"}
    E -->|"default (core)"| F["ThreadPool<br/>in-process"]
    E -->|"--agents N"| G["Agent processes<br/>core/agents.py<br/>spawn pool + Manager queue"]

    F --> H["modules/*.py<br/>BaseModule.run(service)"]
    G --> H
    H --> I["Finding objects<br/>core/finding.py"]

    subgraph SB["Side branches (optional)"]
      N1["core/nuclei.py +<br/>core/nuclei_curate.py<br/>curated nuclei pass"]
      N2["core/webfuzz.py<br/>dir-fuzz (ffuf/feroxbuster)"]
      N3["modules/net_llmnr.py +<br/>net_ipv6.py<br/>passive network checks"]
      N4["core/ai.py<br/>AI advisor (opt-in)"]
    end

    C --> N1
    C --> N2
    D --> N3
    N1 --> I
    N2 --> I
    N3 --> I

    I --> J["core/reporter.py<br/>merge findings"]
    J --> K["reports/<timestamp>/report.md"]
    J --> L["reports/<timestamp>/findings.json"]
    I --> N4
    K --> N4
    N4 --> M["AI advice<br/>(opt-in, third-party for hosted providers)"]

    subgraph WEB["Web dashboard path"]
      W1["web/app.py (Flask)<br/>127.0.0.1:8650"]
      W2["web/runner.py<br/>scan as subprocess per workspace"]
      W3["workspaces/<br/>services, findings, PoC, client report"]
    end

    W1 --> W2
    W2 -->|"invokes"| A
    J --> W3
    W1 --> W3

    subgraph STATUS["Live view"]
      S1["core/status.py<br/>rich status board:<br/>running / done / error"]
    end
    F -.-> S1
    G -.-> S1
```

### ASCII fallback

```text
  Nmap results file (.gnmap / .nmap / .xml)
            |
            v
  +-----------------------------+
  | core/parser.py              |  parse open services
  +-----------------------------+
            |
            v
  Service objects (ip, port, proto, name,
                   product, version, extrainfo, hostname)
            |
            v
  +-----------------------------+
  | core/registry.py            |  auto-discover modules,
  | match ip:port -> module(s)  |  map each Service to handler(s)
  +-----------------------------+
            |
            v
     Concurrency model
      |                 \
      | default (core)   \  --agents N
      v                   v
  ThreadPool          Agent processes (core/agents.py)
  (in-process)        spawn pool + Manager queue
      |                   |
      +---------+---------+
                v
     modules/*.py  BaseModule.run(service)  ---> [live: core/status.py board]
                v                                 running / done / error
     Finding objects (core/finding.py)
                |
   side branches |  (optional, also emit Findings)
   -------------- 
     - core/nuclei.py + core/nuclei_curate.py   (curated nuclei pass)
     - core/webfuzz.py                          (dir-fuzz: ffuf / feroxbuster)
     - modules/net_llmnr.py + net_ipv6.py       (passive LLMNR/NBT-NS/mDNS + IPv6)
     - core/ai.py                               (AI advisor, opt-in)
                |
                v
  +-----------------------------+
  | core/reporter.py            |  merge findings
  +-----------------------------+
            |            |
            v            v
  reports/<ts>/       reports/<ts>/
    report.md           findings.json

  Web dashboard path:
    web/app.py (Flask, 127.0.0.1:8650)
        -> web/runner.py runs a scan as a SUBPROCESS per workspace
        -> subprocess re-enters the pipeline at the Nmap file
        -> workspaces/ hold services, findings, PoC, and client report
```

**Reading the diagram:** the solid vertical path (`Nmap file -> parser -> registry -> modules
-> reporter -> md + json`) is always executed. Side branches attach to the same `Finding`
stream but are opt-in or independently toggled. The dashboard does not reimplement the engine —
it shells out to the same entry points and reads the produced reports back into a workspace.

---

## Per-directory responsibilities

| Directory | Responsibility |
|-----------|----------------|
| `core/` | The engine. `parser.py` (Nmap -> `Service` objects), `registry.py` (module auto-discovery + `ip:port` -> module matching), `agents.py` (multi-process agent pool), `status.py` (live rich status board), `reporter.py` (merge findings -> `report.md` + `findings.json`), `finding.py` (the `Finding` dataclass + severity), `nuclei.py` / `nuclei_curate.py` (curated nuclei pass), `webfuzz.py` (directory fuzzing), and `ai.py` (opt-in AI advisor). |
| `modules/` | The test modules — 65 module classes across 35 files, covering 50+ ports. Each concrete subclass of `BaseModule` (service scope) or `NetworkModule` (network scope) is auto-discovered. Includes the passive network modules `net_llmnr.py` (LLMNR/NBT-NS/mDNS) and `net_ipv6.py` (IPv6). Adding a module = dropping a new `modules/<name>.py` file. |
| `web/` | The Flask dashboard (`app.py`, served on `127.0.0.1:8650`), `runner.py` (launches a scan as a subprocess per workspace), plus `templates/` and `static/`. Provides workspaces, filterable services/findings, a donut + host-map view, a PoC view, and a 7-section client report. |
| `tools/` | Third-party tooling brought in / bootstrapped for the engine to shell out to (installed via `install.sh`). |
| `scripts/` | Helper scripts supporting the framework. |
| `go/` | `go/netrik-scan/` — a small Go fast port scanner (`main.go`, `go.mod`) used by `./netrik discover`. |
| `config/` | Runtime configuration: `settings.yaml`, `creds/` (opt-in credential material for `--creds`), and `wordlists/`. |

Other top-level items referenced by the pipeline: `nuclei-templates/custom/` (the curated custom
template set), `examples/` (`sample.gnmap`, `full-sample.gnmap`), `reports/` (timestamped
output), `workspaces/` (dashboard state), and the launchers `install.sh`, `run.sh`, `netrik`,
plus the CLI entry point `netpentest.py`.

### Entry points

| Command | What it does |
|---------|--------------|
| `./run.sh -i scan.gnmap` | Primary entry. First run bootstraps tools + venv via `install.sh`, then runs the pipeline. |
| `./run.sh serve` | Launches the web dashboard on `127.0.0.1:8650`. |
| `./netrik <scan args>` | Thin wrapper over the same engine, adding persistence / discovery / AI verbs. |
| `./netrik serve` | Launch the dashboard. |
| `./netrik discover <targets> [ports]` | Fast port discovery via the Go scanner. |
| `./netrik ai <scan args>` | Run with the AI advisor. |
| `./netrik screen` / `sessions` / `attach` / `logs` / `stop` | GNU screen session persistence. |
| `./netrik --list-modules` | List the auto-discovered modules. |
| `netpentest.py` | The underlying Python CLI both launchers call. |

---

## Module lifecycle

A module travels through six stages, from discovery to appearing in the report:

```text
  discovery  ->  matching  ->  run  ->  Finding  ->  merge  ->  report
```

1. **Discovery** — `core/registry.py` auto-discovers modules by scanning `modules/*.py` for
   concrete subclasses of `BaseModule` (service scope) or `NetworkModule` (network scope).
   No registration list is edited; dropping a file in `modules/` is enough.
2. **Matching** — the registry maps each parsed `ip:port` `Service` to the module(s) that
   handle it, using each module's class attributes: `ports` (list of ints), `proto`
   (`"tcp"`/`"udp"`), and optional `service_hints`.
3. **Run** — each matched module's `run(self, service)` is invoked concurrently (see
   [Concurrency model](#concurrency-model)). Inside `run`, the module uses the helpers on
   `self`: `cfg(key)` (read config), `have(tool)` (is a CLI installed), `sh(cmd)` / `nmap(...)`
   (run external commands via the Runner), `grab(...)` (banner/probe), `note(target, reason)`
   (record a coverage gap), `log(msg)`, and `is_root` / `sudo`. All external activity is
   detection/validation-only (see [Safety model](#safety-model)).
4. **Finding** — the module builds `Finding` objects with the `self.finding(...)` helper and
   returns them as a list.
5. **Merge** — `core/reporter.py` collects the `Finding` lists from every module and merges
   them (findings share `affected` lists of `"ip:port"` targets).
6. **Report** — the reporter writes `reports/<timestamp>/report.md` and `findings.json`.

### Network-scope modules

Network-scope modules subclass `NetworkModule` (`scope="network"`). They run **once** (not
per-service) when invoked with `--net-attacks -I <iface>`, require root, and build findings
with `net_finding(...)` instead of `finding(...)`. The passive checks in `modules/net_llmnr.py`
and `modules/net_ipv6.py` are validation-only — they observe LLMNR/NBT-NS/mDNS and IPv6 traffic
but never poison or answer.

### The `Finding` dataclass

Defined in `core/finding.py`. Fields:

| Field | Type / notes |
|-------|--------------|
| `title` | str |
| `description` | str |
| `cwe` | CWE identifier |
| `cvss_score` | float, 0–10 |
| `cvss_vector` | CVSS v3.1 vector string |
| `steps_to_reproduce` | list[str] |
| `impact` | str |
| `remediation` | str |
| `module` | producing module |
| `affected` | list of `"ip:port"` |
| `evidence` | captured evidence |
| `references` | list |
| `status` | `Confirmed` / `Suspected` |

**Severity is derived from `cvss_score`** — modules do not set a severity label directly. In the
rendered report each finding is laid out as: Title, Description, CWE, CVSS (v3.1 score + vector),
Steps to Reproduce, Impact, Remediation, plus Evidence, References, and Status.

---

## Concurrency model

Netrik runs modules concurrently. There are two interchangeable executors, selected at the CLI:

### Default: in-process thread pool

With no `--agents` flag, the core runs modules in an in-process **ThreadPool**. Threads are a
natural fit because module work is dominated by external commands and network I/O (`sh`,
`nmap`, banner grabs) rather than CPU. Thread count is tunable with `-t/--threads`.

### `--agents N`: isolated worker processes

With `--agents N`, work is distributed across **N isolated worker processes** managed by
`core/agents.py` using a **spawn pool**. Work items are handed to the workers over a
**Manager queue**, so each agent process runs modules in isolation from the others and from the
parent. This gives stronger fault isolation (a crashing module cannot take down siblings) at
the cost of process-spawn overhead and cross-process serialization.

```text
  Default (ThreadPool)                 --agents N (process pool)
  ---------------------                -------------------------
   parent process                       parent process
     |                                    |  Manager queue
     +-- thread ---- module               +====> agent proc 1 -- module
     +-- thread ---- module               +====> agent proc 2 -- module
     +-- thread ---- module               +====> ...
     +-- ...                              +====> agent proc N -- module
   shared address space                 isolated address spaces
```

### Live status board

Either way, `core/status.py` renders a live **rich** status board showing each unit of work as
**running / done / error**, so the operator sees progress in real time regardless of executor.

---

## The web dashboard

The dashboard is a Flask app (`web/app.py`) served on `127.0.0.1:8650` (launched via
`./run.sh serve` or `./netrik serve`). It is a front end over the same engine — it does **not**
reimplement scanning.

**How scans run:** the dashboard organizes work into **workspaces**. To run a scan, `web/app.py`
hands off to `web/runner.py`, which launches the scan as a **subprocess per workspace**. That
subprocess re-enters the standard pipeline (Nmap file -> parser -> registry -> modules ->
reporter), and its `report.md` + `findings.json` outputs are read back into the workspace. Running
as a subprocess keeps each workspace's scan isolated from the web process and from other
workspaces.

```text
  Browser  ->  web/app.py (Flask, 127.0.0.1:8650)
                   |
                   |  per workspace
                   v
              web/runner.py  --spawn-->  scan subprocess
                                            |
                                            v
                                 parser -> registry -> modules -> reporter
                                            |
                                            v
                                 report.md + findings.json
                                            |
                   +------------------------+
                   v
              workspace (services, findings, PoC, client report)
```

**What the dashboard surfaces:** workspaces, filterable services and findings, a donut chart +
host-map overview, a PoC view, and a 7-section client report. The AI advisor can also be driven
from the dashboard (opt-in).

---

## Side branches

These run alongside the core module pipeline. They emit into the same `Finding` stream (except
the AI advisor, which consumes findings/reports) and are individually toggled.

| Branch | Code | Behavior | Toggle |
|--------|------|----------|--------|
| Curated nuclei | `core/nuclei.py` + `core/nuclei_curate.py` | Runs **only** a curated template set (`nuclei-templates/custom/`); drops printer/DoS/noisy templates. | On by default; `--no-nuclei` to skip, `--curate-nuclei` to (re)curate. |
| Directory fuzzing | `core/webfuzz.py` | Content/dir discovery via `ffuf` / `feroxbuster`. | On by default; `--no-fuzz` to skip. |
| Passive network checks | `modules/net_llmnr.py`, `modules/net_ipv6.py` | LLMNR/NBT-NS/mDNS + IPv6, **validation-only** (Responder `-A`, tcpdump; never poison/answer). Network scope, needs root. | `--net-attacks -I <iface>`. |
| Fast discovery | `go/netrik-scan/` | Go fast port scanner feeding `./netrik discover`. | `./netrik discover <targets> [ports]`. |
| AI advisor | `core/ai.py` | Opt-in advice over scan data / findings. For hosted providers, scan data (IPs/ports/banners/findings) is sent to a third party; a local `openai-compatible` endpoint keeps data on-prem. The API key is never stored/logged. | `--ai` / `--ai-only`, `--ai-provider` (`claude`/`openai`/`openai-compatible`), `--ai-model`, `--ai-key`, `--ai-base-url`, `--ai-findings`, `--ai-dry-run`; or the dashboard. |

### Selected CLI flags relevant to the pipeline

`-i/--input`, `-o/--output`, `-c/--config`, `-m/--modules`, `--only-ports`, `--exclude-hosts`,
`-t/--threads`, `--agents N`, `--creds`, `--rate`, `--net-attacks`, `-I/--interface`,
`--subnet`, `--no-nuclei`, `--no-fuzz`, `--dry-run`, `--no-live`, `--list-modules`,
`--curate-nuclei` (all on `netpentest.py`, via `./run.sh` or `./netrik`).

---

## Safety model

Every module, side branch, and the dashboard must reflect these constraints:

- **Detection / validation only.** Safe Nmap NSE scripts + read-only protocol queries; **no
  exploit payloads**.
- **Never destructive.** No DoS, no `snmpset` / `CONFIG SET` / `DROP` / `INSERT`, no container
  create/exec, no printer print jobs, no ICS writes.
- **Network checks are passive.** Responder `-A` / tcpdump; never poison or answer.
- **Credential testing is opt-in** (`--creds`): tiny wordlists, low thread counts; the user
  confirms the lockout policy first.
- **AI advisor is opt-in** (`--ai` / `--ai-only` or the dashboard). Hosted providers receive
  scan data (IPs/ports/banners/findings); a local `openai-compatible` endpoint keeps data
  on-prem. The API key is never stored or logged.
- **Authorized use only.** Run only against systems you own or are explicitly contracted to
  test.

When contributing a module, keep it inside these bounds — the framework's value depends on being
safe to run on a live production network.

---

## CONTRIBUTING pointer

To add a module:

1. Create `modules/<name>.py`.
2. Subclass `BaseModule` (service scope) or `NetworkModule` (network scope).
3. Set the class attributes: `name` (str), `ports` (list[int]), `proto` (`"tcp"`/`"udp"`), and
   optional `service_hints`.
4. Implement `run(self, service)` and return a list of `Finding` objects built with
   `self.finding(...)` (or `net_finding(...)` for network-scope modules).
5. Use the `self` helpers — `cfg`, `have`, `sh` / `nmap`, `grab`, `note`, `log`, `is_root` /
   `sudo` — and stay within the [Safety model](#safety-model).

The registry discovers it automatically on the next run; verify with `./netrik --list-modules`.

---

_Netrik is MIT-licensed. Maintainer: Harsh Bothra (`hbothra22`), hbothra22@gmail.com._
