<p align="center"><img src="web/static/logo.png" width="120" alt="Netrik logo"></p>

<h1 align="center">Netrik</h1>
<p align="center"><em>See Beyond the Network.</em></p>

<p align="center">
Nmap-driven <b>internal-network service penetration testing</b> — a dedicated
per-service test module for every open port, a live status board, a curated
nuclei pass, a branded web dashboard, and an opt-in AI advisor.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-2F80ED.svg"></a>
  <img alt="Python 3.9+" src="https://img.shields.io/badge/Python-3.9%2B-00C8FF.svg">
  <img alt="Platform: Linux | macOS" src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-111827.svg">
  <img alt="Mode: detection-only" src="https://img.shields.io/badge/mode-detection--only-00C853.svg">
  <a href="DISCLAIMER.md"><img alt="Use: authorized only" src="https://img.shields.io/badge/use-authorized%20only-FF3D57.svg"></a>
</p>

<p align="center">
  <img src="docs/demo.svg" width="760"
       alt="Netrik terminal demo: scanning an internal network, then generating AI test-case suggestions">
</p>

Feed it an Nmap results file. Netrik parses the open ports, dispatches a
dedicated per-service testing module to every host running that service, runs
engagement-scope network checks (LLMNR/NBT-NS/mDNS + IPv6 validation) and a
**curated** nuclei pass + directory fuzzing over web targets — all concurrently
with a **live real-time status board** — then writes a detailed findings report.

Each finding is reported as:
**Title · Description · CWE · CVSS · Steps to Reproduce · Impact · Remediation**
(plus Evidence and References).

> ⚠️ **Authorized testing only.** Run Netrik **only** against systems you own or
> are explicitly authorized (in writing) to assess. All vulnerability checks are
> **detection/validation-only** — no exploitation, no DoS, no printer print jobs,
> no destructive database writes. Credential testing and the AI advisor are
> opt-in. **Read the [full disclaimer](DISCLAIMER.md) before use.**

> CLI: `./netrik` is the primary command (a thin wrapper over `./run.sh`, which
> still works); the internal Python package is `netpentest`.

## Contents

- [Quick start](#quick-start)
- [Fast discovery, parallelism & persistence](#fast-discovery-parallelism--persistence)
- [Web dashboard](#web-dashboard)
- [AI advisor (opt-in)](#ai-advisor-opt-in)
- [Coverage — 65 modules across 50+ ports](#coverage--65-modules-across-50-ports)
- [What's checked (highlights)](#whats-checked-highlights)
- [Usage](#usage) · [Configuration](#configuration) · [Installed tooling](#installed-tooling)
- [Safety model](#safety-model)
- [Documentation](#documentation) · [Contributing](#contributing) · [License](#license) · [Credits](#credits--acknowledgements)

---

## Quick start

```bash
./netrik -i scan.gnmap                     # first run auto-installs everything
./netrik -i examples/full-sample.gnmap     # broad-coverage demo scan
./netrik serve                             # launch the web dashboard (:8650)
./netrik --list-modules                    # show all modules
```

`netrik` is the primary command (a thin wrapper over `run.sh`, which still works
as an alias). Brand assets in `web/static/`: `logo.png` (emblem) / `logo-full.png`
(full lockup), `favicon.ico`, `apple-touch-icon.png`, `og-image.png`. Brand fonts
(Space Grotesk, JetBrains Mono, Inter) are **self-hosted** under `web/static/fonts/`
(OFL, latin subset) — no CDN, fully offline.

Reports land in `reports/<timestamp>/report.md` and `findings.json`.

---

## Fast discovery, parallelism & persistence

**`netrik-scan` (Go)** — a small, dependency-free concurrent TCP scanner for the
discovery phase (goroutine worker pool + token-bucket rate limiter), emitting
nmap-greppable output the engine consumes directly:

```bash
./netrik discover 10.0.0.0/24 top          # fast sweep -> reports/discover-*.gnmap
./netrik discover @hosts.txt 1-1024
./netrik -i reports/discover-*.gnmap        # then run the module sweep
```

`discover` uses `netrik-scan` if built (else masscan, else parallel-chunked nmap).
Everything downstream stays Python — Go is used only where it's genuinely faster
(mass port scanning), not for a full rewrite.

**Agent-based parallel scans** — run the module sweep across N **isolated worker
processes** instead of threads (crash isolation + true parallelism; status/logs
stream back to the live board over a queue):

```bash
./netrik --agents 12 -i scan.gnmap          # 12 agent processes
```

**Persistent runs (survive SSH/terminal disconnects)** via GNU `screen`:

```bash
./netrik screen --agents 12 -i scan.gnmap --creds   # detached background session
./netrik sessions                                    # list running sessions
./netrik attach [name]                               # attach (Ctrl-A D to detach)
./netrik logs   [name]                               # tail a session's log
./netrik stop   [name|all]                           # stop a session
./netrik screen serve --host 0.0.0.0                 # keep the dashboard alive
```

**`core/probe.py`** — a pure-Python (stdlib-only) probe library used as a
fallback when external tools are absent: `port_open`, `tcp_banner`, `tls_info`
(cert + weak-protocol detection), `http_head`, and a raw `smb_signing` negotiate
check. No external deps, fully defensive (never raises into a scan).

---

## Web dashboard

```bash
./run.sh serve                 # http://127.0.0.1:8650 (localhost-bound)
./run.sh serve --host 0.0.0.0 --port 9000
```

A branded, interactive browser UI (**Netrik** — logo, Netrik palette, theme-aware, self-contained):

- **At-a-glance overview** — a severity **donut chart**, clickable legend, and a
  **Risk Posture** readout. Click any donut segment/legend row to filter findings
  to that severity.
- **Host map** — an interactive grid of host nodes, each border-coloured by its
  highest severity with a mini severity-distribution bar; click a host to see all
  its findings.
- **Findings toolbar** — expand/collapse all, a live "X of Y" count, and
  severity-coloured cards.
- Toast notifications, sortable columns with sort arrows, and copy-to-clipboard
  repro commands.
- **Workspaces** — isolated engagements; create/open/delete from the browser.
- **Run scans from the web** — upload a **hosts file** (nmap runs automatically,
  then the modules) or an **Nmap results file** (`.gnmap/.nmap/.xml` — nmap is
  skipped and results are parsed). Live progress bar while it runs.
- **Services Open** — a table of *Service · IP · Port · Proto · Product/Version ·
  #Findings*, with **filtering by IP, service, port, severity, and free-text
  search**. Filters are cross-linked: pick an IP and the services **and** findings
  narrow to that host.
- **Hosts** — per-IP drill-down cards; click through to all of a host's findings.
- **Findings** — severity-ordered, each expandable into a full **PoC report**
  (Title · Severity/CVSS/Status/CWE/Affected · Description · Steps to Reproduce ·
  Impact · Evidence · Remediation · References) with copy-to-clipboard commands.
- **Client report** — a print/PDF-ready report following the 7-section pentest
  report-writing structure (cover · executive summary · scope & methodology ·
  findings · attack narrative · remediation roadmap · appendix).
- **Coverage** tab surfaces the *Not Tested* notes so gaps stay visible.
- **AI Advisor** tab — opt-in, bring-your-own key. Paste an LLM key (or point at a
  local model) and get prioritized test-case suggestions, attack-path ideas and
  CVE leads for the workspace. *Preview data sent* shows exactly what would leave
  first; the key is used for that one request and never stored. See below.
- Light/dark theme, self-contained (no external assets — works offline).

> The server launches scans, so it **binds to 127.0.0.1 by default** — only
> expose it (`--host`) on a trusted network. Workspace names and uploads are
> validated/sandboxed to the workspace directory.

---

## AI advisor (opt-in)

Bring **your own** LLM API key and Netrik turns the parsed scan (open services,
banners) plus any existing findings into a prioritized, *detection-oriented*
test plan: per-service test cases with commands, candidate attack paths, CVE/
version leads, and quick wins. It is **off by default** and works with any of:

| Provider | `--ai-provider` | Key from | Default model |
|----------|-----------------|----------|---------------|
| Claude (Anthropic) | `claude` | `ANTHROPIC_API_KEY` / `--ai-key` | `claude-opus-4-8` |
| OpenAI (GPT / "Codex") | `openai` | `OPENAI_API_KEY` / `--ai-key` | `gpt-4o` |
| Local / OpenAI-compatible | `openai-compatible` | optional | `--ai-model` (e.g. `llama3.1:8b`) |

```bash
./netrik ai -i scan.gnmap                              # Claude (ANTHROPIC_API_KEY)
./netrik ai -i scan.gnmap --ai-provider openai         # OpenAI
./netrik ai -i scan.gnmap --ai-provider openai-compatible \
           --ai-base-url http://localhost:11434/v1 --ai-model llama3.1:8b   # local, on-prem
./netrik ai -i scan.gnmap --ai-dry-run                 # print exactly what WOULD be sent
./netrik -i scan.gnmap --ai                            # run the scan THEN the advisor
```

Output is written next to the report as `ai-analysis.md` + `ai-analysis.json`.
In the web dashboard the same lives under the **AI Advisor** tab.

**Privacy / safety:**
- **Data egress** — a *hosted* provider (Claude/OpenAI) receives IPs, ports,
  service/version banners and existing finding text. To keep engagement data
  fully on-prem, use `openai-compatible` against a local model (Ollama / LM
  Studio / vLLM). `--ai-dry-run` (CLI) and *Preview data sent* (web) show the
  exact payload before anything is transmitted.
- **Key handling** — the key is read from `--ai-key` / env / the web form only.
  It is never logged, never written to a report or workspace file, and is
  redacted from errors.
- **No SDK dependency** — talks the providers' REST APIs over the Python stdlib,
  so it works offline against a local model.
- The model is instructed to suggest **validation/enumeration** steps, not
  weaponized exploits or DoS — consistent with the rest of Netrik. Treat every
  suggestion as a lead to confirm.

---

## Coverage — 65 modules across 50+ ports

**Core services**
`ftp(21,990)` · `ssh(22,2222)` · `telnet(23,2323)` · `smtp(25,465,587)` ·
`dns(53)` · `smb(139,445)` · `msrpc(135)` · `netbios(137)` · `ldap(389,636,3268,3269)` ·
`snmp(161)` · `rdp(3389)` · `vnc(5900-5903)` · `winrm(5985,5986)`

**Mail / file / legacy**
`pop3(110,995)` · `imap(143,993)` · `nfs(111,2049)` · `rsync(873)` · `tftp(69)` ·
`afp(548)` · `finger(79)` · `rservices(512-514)` · `ident(113)` · `x11(6000-6001)` ·
`ntp(123)` · `kerberos(88)`

**Databases / datastores**
`mysql(3306)` · `mssql(1433)` · `postgres(5432)` · `oracle(1521-1529)` ·
`redis(6379)` · `mongodb(27017-8)` · `elasticsearch(9200,9300)` · `kibana(5601)` ·
`couchdb(5984,6984)` · `influxdb(8086)` · `memcached(11211)` · `cassandra(9042,9160)`

**Web / middleware / containers**
`http(80,443,8000,8080,8443,8888,9000)` · `ajp(8009)` · `rmi(1099,1098)` ·
`weblogic(7001,7002)` · `docker(2375,2376)` · `docker_registry(5000)` ·
`kubernetes(6443,8443,10250,10255)`

**Messaging / proxies / misc**
`mqtt(1883,8883)` · `amqp(5671,5672)` · `rabbitmq_mgmt(15672)` · `kafka(9092)` ·
`zookeeper(2181)` · `activemq(61616,8161)` · `squid(3128,8080)` · `socks(1080)` ·
`epmd(4369)` · `distcc(3632)` · `cisco_smi(4786)` · `sip(5060,5061)` · `adb(5555,5037)`

**ICS / OT / hardware** (identification, strictly read-only)
`modbus(502)` · `bacnet(47808)` · `s7comm(102)` · `ipmi(623)` · `printer(9100,515,631)`

**Network-scope (engagement-wide, passive validation)**
`llmnr` — LLMNR/NBT-NS/mDNS poisoning exposure · `ipv6` — IPv6/mitm6 DNS-takeover exposure

Run `./run.sh --list-modules` for the authoritative list. Non-standard ports
still match by nmap **service name** hint. Add a service by dropping a
`modules/<name>.py` subclassing `BaseModule` — it is auto-discovered.

---

## What's checked (highlights)

- **FTP/SSH/Telnet**: anonymous access, vsftpd backdoor, weak crypto, cleartext, device fingerprints, NTLM info leak, default creds*
- **SMB**: MS17-010/MS08-067, signing-not-required (relay), SMBv1, null session, anon shares
- **SNMP**: default community, full system enumeration (Windows users/shares/processes/software), v1/v2c cleartext, write-community (read-confirm only)
- **DNS**: AXFR zone transfer, open recursion, version.bind, cache snooping
- **LDAP/RDP/Kerberos**: anonymous bind, NLA/BlueKeep/MS12-020, SID/user enumeration
- **NFS/rsync/TFTP/AFP**: world-readable exports, anonymous module/file access
- **Databases & datastores**: empty/default creds, unauthenticated Redis/Mongo/Elasticsearch/CouchDB/Memcached/etc. (RCE surfaces)
- **Containers/orchestration**: unauthenticated Docker Engine API (root RCE), open registry, anonymous kube-apiserver / kubelet
- **Java middleware**: AJP Ghostcat (CVE-2020-1938), RMI deserialization surface, WebLogic T3
- **ICS/hardware**: exposed Modbus/BACnet/S7, IPMI cipher-0 & RAKP hash disclosure, printer exposure (no print jobs sent)
- **Web**: curated nuclei pass, directory/content fuzzing, risky methods, `.git`/secrets exposure, missing security headers, WebDAV
- **Network**: LLMNR/NBT-NS/mDNS poisoning and IPv6/mitm6 exposure — **validated passively** (Responder `-A` analyze mode / tcpdump only; never poisons)

`*` credential checks only run with `--creds` (throttled, lockout-aware).

---

## Real-time status

A live board shows every task's state (`QUEUED / RUNNING / DONE / ERROR`),
per-task elapsed time, finding counts, and a rolling activity log — so you can
always see what is running and that nothing is stuck. Non-TTY runs print
periodic plain-text status.

---

## Usage

```
./run.sh -i <scan>              Nmap .gnmap / .nmap / .xml input (required)
         -o <dir>               output directory (default: reports/)
         -m, --modules a,b,c    only run these modules
         --only-ports 21,22     only test these ports
         --exclude-hosts ip,ip  skip these hosts
         -t, --threads N        concurrent workers (default: 10)
         --creds                enable opt-in credential testing (throttled)
         --rate N               nmap --max-rate packets/sec
         --net-attacks -I eth0  run network-scope LLMNR/IPv6 validation (root)
         --subnet 10.0.0.0/24   scope label for network-scope checks
         --no-nuclei            skip the curated nuclei pass
         --no-fuzz              skip web directory fuzzing
         --dry-run              print commands without executing
         --no-live              disable live board (plain logging)
         --list-modules         list modules and exit
         --curate-nuclei        (re)build the curated nuclei template set and exit
         --reinstall            force re-bootstrap of tools

./run.sh serve [--host H] [--port P] [--workspaces DIR]   # launch the web dashboard
```

Examples:

```bash
./run.sh -i scan.gnmap -m ftp,ssh,smb,snmp -t 16
./run.sh -i scan.xml --only-ports 445,139,2375,9200
./run.sh -i scan.gnmap --net-attacks -I eth0 --subnet 10.0.0.0/24    # needs root
./run.sh -i scan.gnmap --creds                                       # authorized only
```

---

## Configuration

`config/settings.yaml` controls timeouts, `nmap --max-rate`, thread count,
credential/community wordlists, directory-fuzzing (wordlist, rate, bounds),
nuclei (curated dir, rate limits), and network-scope capture settings. CLI flags
override the file.

---

## Installed tooling

`install.sh` (first run) installs via Homebrew (macOS) or apt/dnf/yum/pacman
(Linux): **nmap, smbclient, hydra, nbtscan, onesixtyone, snmp, ldap-utils,
redis, tcpdump, ipmitool, nfs client, postgresql-client, nikto, ffuf,
feroxbuster, nuclei, SecLists**, plus a Python venv with **rich, PyYAML,
defusedxml, ssh-audit, impacket, enum4linux-ng, smbmap, mitm6**, and clones
**Responder** (used in analyze mode only). It then updates + **curates** nuclei
templates and writes `env.sh` (sourced by `run.sh`). Tools that fail to install
are reported, and their modules are skipped with a note in the report's
**Coverage / Not Tested** section — gaps are never silent. A Go fallback
(`go install`) is used for nuclei/ffuf/kerbrute where packages are unavailable.

---

## Safety model

- **Detection/validation only** — vuln checks use Nmap's *safe* NSE scripts and
  read-only protocol queries; no exploit payloads are sent.
- **Never destructive** — no DoS, no `snmpset`/`CONFIG SET`/DROP/INSERT, no
  container creation/exec, no printer print jobs, no ICS writes.
- **Network checks are passive** — LLMNR/IPv6 validation only *listens*
  (Responder `-A` / tcpdump); it never poisons or answers queries.
- **Credential testing is opt-in** (`--creds`) with tiny wordlists, low thread
  counts and wait times — you are responsible for confirming account-lockout
  policy before use.
- **AI advisor is opt-in** (`--ai`/`--ai-only` or the dashboard) and, for hosted
  providers, sends scan data to a third party — use a local `openai-compatible`
  endpoint to keep data on-prem; the API key is never stored. Its suggestions are
  detection-oriented leads to confirm, not verified vulnerabilities.
- Treat all tool output as leads and manually confirm findings before reporting.

---

## Documentation

| Doc | What's in it |
|-----|--------------|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Data flow, directory responsibilities, module lifecycle, concurrency model |
| [docs/MODULES.md](docs/MODULES.md) | Full reference of what each module checks (detection-only), by category |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Dev setup + a step-by-step guide to writing a new module |
| [SECURITY.md](SECURITY.md) | Authorized-use policy + how to report a vulnerability in Netrik |
| [DISCLAIMER.md](DISCLAIMER.md) | Full legal / authorized-use disclaimer |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |

A container image is available too — see the [`Dockerfile`](Dockerfile):

```bash
docker build -t netrik .
docker run --rm -v "$PWD:/data" netrik -i /data/scan.gnmap
docker run --rm -p 127.0.0.1:8650:8650 netrik serve --host 0.0.0.0
```

---

## Contributing

Contributions are welcome — most often a new **service module** (one
`modules/<name>.py` file the engine auto-discovers). Start with
[CONTRIBUTING.md](CONTRIBUTING.md), which walks through the `BaseModule` contract
with a complete example, and please read the
[Code of Conduct](CODE_OF_CONDUCT.md). The one hard rule: **detection/validation
only** — no exploit or destructive code will be merged.

Before opening a PR, run the same checks CI runs:

```bash
python -m compileall -q core modules web tools && python -m py_compile netpentest.py
bash -n run.sh netrik install.sh
for f in web/static/*.js; do node --check "$f"; done
./run.sh -i examples/sample.gnmap --list-modules
```

---

## Disclaimer

Netrik is offensive security tooling for **authorized** assessments only. Use it
solely against systems you own or are explicitly contracted to test. The
authors accept no liability for misuse or for any damage arising from its use.
By using Netrik you accept full responsibility for your actions — see the full
[**DISCLAIMER**](DISCLAIMER.md).

---

## License

Released under the [MIT License](LICENSE) © 2026 Harsh Bothra. The MIT grant
covers copyright only; it does not authorize testing of systems you are not
permitted to assess (see [Disclaimer](#disclaimer)). Third-party tools and fonts
Netrik bundles or invokes remain under their own licenses.

---

## Credits & acknowledgements

Built and maintained by **Harsh Bothra** ([@harsh-bothra](https://github.com/harsh-bothra)).

Netrik stands on the shoulders of the security community and the tools it
orchestrates — thank you to the maintainers of:

- [Nmap](https://nmap.org/) & the NSE — the scanning + detection backbone
- [Nuclei](https://github.com/projectdiscovery/nuclei) (ProjectDiscovery) — templated web checks
- [Responder](https://github.com/lgandx/Responder) (lgandx) — LLMNR/NBT-NS analysis (validation mode)
- [Impacket](https://github.com/fortra/impacket), [enum4linux-ng](https://github.com/cddmp/enum4linux-ng), [smbmap](https://github.com/ShawnDEvans/smbmap), [ssh-audit](https://github.com/jtesta/ssh-audit), [mitm6](https://github.com/dirkjanm/mitm6) (dirkjanm)
- [ffuf](https://github.com/ffuf/ffuf) & [feroxbuster](https://github.com/epi052/feroxbuster) — content discovery
- [SecLists](https://github.com/danielmiessler/SecLists) — wordlists
- Methodology inspiration from [HackTricks](https://book.hacktricks.xyz/) (Carlos Polop)

Bundled brand fonts — [Space Grotesk](https://github.com/floriankarsten/space-grotesk),
[JetBrains Mono](https://github.com/JetBrains/JetBrainsMono), and
[Inter](https://github.com/rsms/inter) — are used under the SIL Open Font License.

Each tool is used under its own license; Netrik only invokes or bundles them.

<p align="center"><sub><b>Netrik</b> · See Beyond the Network · MIT © 2026 Harsh Bothra</sub></p>
