# Contributing to Netrik

Thanks for your interest in improving **Netrik** — *See Beyond the Network*.

Netrik is an internal-network **service** penetration-testing framework for
**authorized** engagements. You feed it an Nmap results file
(`.gnmap` / `.nmap` / `.xml`); it parses the open services, dispatches per-service
test modules to the hosts running each service, and writes a detailed findings
report. Most contributions are new **service modules** — dropping a single
`modules/<name>.py` file is enough for the engine to auto-discover and dispatch
it — but bug fixes, engine improvements, and dashboard work are equally welcome.

Please read the two non-negotiable rules below before you write any code:

1. **Detection / validation only.** No exploit payloads, no destructive actions.
   See [The detection-only rule](#the-detection-only-rule-hard-requirement).
2. **Authorized use only.** Netrik is a tool for systems you own or are
   explicitly contracted to test. See [Code of Conduct & authorized use](#code-of-conduct--authorized-use).

---

## Table of contents

- [The detection-only rule (hard requirement)](#the-detection-only-rule-hard-requirement)
- [Local development setup](#local-development-setup)
- [Project layout](#project-layout)
- [How to add a service module](#how-to-add-a-service-module)
- [Network-scope modules](#network-scope-modules)
- [Coding style](#coding-style)
- [Running the built-in checks](#running-the-built-in-checks)
- [Commit & pull-request process](#commit--pull-request-process)
- [Code of Conduct & authorized use](#code-of-conduct--authorized-use)
- [License](#license)

---

## The detection-only rule (hard requirement)

Netrik's entire value rests on being safe to run inside a client's production
network. This is not a guideline — it is a **merge gate**. Contributions that
break the safety model will be rejected regardless of how useful the check is.

Every module, helper, and code path **must**:

- **Detect and validate only.** Use safe Nmap NSE scripts and read-only protocol
  queries (banner grabs, version reads, config *reads*). Prove a weakness exists;
  never weaponize it.
- **Never be destructive.** No DoS, no amplification floods, no `snmpset`, no
  `CONFIG SET`, no `DROP` / `INSERT` / `UPDATE`, no container `create`/`exec`, no
  printer print jobs, no ICS/OT writes — nothing that changes target state.
- **Never poison or answer** on the network. Passive network checks (LLMNR /
  NBT-NS / mDNS / IPv6) observe and validate only (e.g. `Responder -A`,
  `tcpdump`). They must never poison, spoof, or reply to a victim.
- **Keep credential testing opt-in.** Any auth test must be gated behind
  `--creds` (`self.creds_enabled`), use tiny wordlists and low thread counts, and
  assume the operator has confirmed the account-lockout policy first.
- **Send nothing off-box by default.** The AI advisor is opt-in only. Do not add
  code that phones home, uploads scan data, or exfiltrates results.

If your check *needs* to send an exploit payload or mutate the target to prove
the issue, it does not belong in Netrik. Report the safe indicator instead, and
mark the finding `status="Suspected"` when detection is inferential rather than
confirmed.

---

## Local development setup

### 1. Clone

```bash
git clone https://github.com/harsh-bothra/netrik.git
cd netrik
```

### 2. Full bootstrap (first run does everything)

Netrik is stdlib-heavy on purpose, so setup is minimal. The first invocation of
`./run.sh` detects that the environment is not yet provisioned and bootstraps
everything for you via `install.sh` — it creates the Python virtualenv, installs
the dependencies from `requirements.txt`, installs the external CLI tooling
(best-effort; tools that fail are reported and their modules are skipped and
noted at runtime), curates the nuclei template set, and writes `env.sh`:

```bash
./run.sh -i examples/sample.gnmap
```

To force a clean re-bootstrap later:

```bash
./run.sh --reinstall
```

Once bootstrapped, `./netrik` is a thin wrapper over `./run.sh` that adds the
persistence / discovery / AI verbs (`serve`, `discover`, `ai`, `screen`,
`sessions`, `attach`, `logs`, `stop`). Everything else passes straight through to
a scan.

Requirements: **Python 3.9+**, Bash, and a package manager (`install.sh` supports
Homebrew on macOS and `apt` / `dnf` / `yum` / `pacman` on Linux). The core Python
deps are `rich`, `PyYAML`, and `defusedxml`; the dashboard adds `Flask`; and a
few security tools ship as Python packages (`ssh-audit`, `impacket`,
`enum4linux-ng`, `smbmap`).

### 3. Lightweight path for web-only dev

If you are only working on the Flask dashboard (`web/`) and don't need the full
external toolchain, you can skip the heavy bootstrap and run the web app against
a minimal environment:

```bash
python3 -m venv .venv-web
source .venv-web/bin/activate
pip install Flask PyYAML
python web/app.py            # -> http://127.0.0.1:8650
```

`web/app.py` fails gracefully with an install hint if Flask is missing, so you'll
know immediately if the venv isn't active. To change the bind address/port:

```bash
python web/app.py --host 127.0.0.1 --port 9000
```

> **Note:** the dashboard *launches scans*, so it binds to `127.0.0.1` by
> default. Do not expose it to untrusted networks during development.

Through the full toolchain, the same server is launched with `./run.sh serve`
(or `./netrik serve`).

---

## Project layout

Get oriented before you change anything:

| Path | What lives there |
| --- | --- |
| `netpentest.py` | CLI entry point + argument parsing |
| `run.sh` | Bootstrap-on-first-run launcher; `run.sh serve` starts the dashboard |
| `netrik` | Thin wrapper adding persistence / discovery / AI verbs |
| `install.sh` | First-run tool + venv bootstrap |
| `core/` | The engine: `parser.py`, `registry.py`, `runner.py`, `reporter.py`, `finding.py`, `status.py`, `agents.py`, `nuclei.py`, `nuclei_curate.py`, `webfuzz.py`, `probe.py`, `ai.py` |
| `modules/` | Service and network test modules (`base.py` holds the base classes) |
| `web/` | Flask dashboard: `app.py`, `runner.py`, `templates/`, `static/` |
| `config/` | `settings.yaml`, credential lists, wordlists |
| `nuclei-templates/custom/` | Curated custom nuclei templates |
| `examples/` | `sample.gnmap`, `full-sample.gnmap` for local testing |
| `go/netrik-scan/` | Small Go fast port scanner (`main.go`, `go.mod`) |
| `scripts/`, `tools/` | Helper scripts and vendored tooling |

The key contract you'll interact with is in `modules/base.py` (`BaseModule`,
`NetworkModule`) and `core/finding.py` (the `Finding` dataclass).

---

## How to add a service module

Adding a module is deliberately a one-file operation. `core/registry.py`
auto-discovers every concrete subclass of `BaseModule` in `modules/*.py` and maps
each `ip:port` Service to the module(s) that handle it — **no registration list
to edit.** Drop the file, and it's live.

### 1. Pick a unique name and check for collisions

Names and port coverage should not silently duplicate an existing module. List
what's already there first:

```bash
./run.sh --list-modules
```

### 2. Create `modules/<name>.py`

Subclass `BaseModule`, set the class attributes, and implement
`run(self, service)` returning a list of `Finding` objects built with the
`self.finding(...)` helper. Here is a complete, detection-only example
(`modules/chargen.py`) modeled on the existing modules:

```python
"""Character Generator (chargen, 19/tcp) exposure — detection only."""
from __future__ import annotations

from typing import List

from core.finding import Finding
from modules.base import BaseModule


class ChargenModule(BaseModule):
    name = "chargen"                 # unique; shown by --list-modules and --modules
    ports = [19]                     # ip:port Services on these ports dispatch here
    proto = "tcp"                    # "tcp" or "udp"
    service_hints = ["chargen"]      # nmap service-name substrings, for odd ports

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []

        # have(): is the external tool installed? If not, record a coverage gap
        # with note() and bail — never crash the run.
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; chargen checks skipped")
            return findings

        # nmap()/sh() run external commands via the Runner and return a result
        # with .out (merged stdout+stderr), .code, .ok, .timed_out.
        # Both honour --dry-run automatically (they print, they don't execute).
        r = self.nmap(svc, scripts="banner")
        out = r.out

        # Only assert a finding when the evidence is real — avoid false positives.
        if "chargen" not in out.lower():
            self.log(f"{svc.ip}:{svc.port} chargen: no service response")
            return findings

        findings.append(self.finding(
            svc,
            title="Chargen Service Enabled (Amplification / Reflection Surface)",
            description=(
                "The legacy Character Generator service is reachable and responds "
                "to unauthenticated requests. It serves an endless stream of "
                "characters and has no modern use; when reachable it is a classic "
                "UDP amplification/reflection primitive and an unnecessary attack "
                "surface on the host."),
            cwe="CWE-406: Insufficient Control of Network Message Volume",
            cvss_score=5.3,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
            steps=[
                f"Confirm the port is open and fingerprint it: "
                f"`nmap -p {svc.port} -sV {svc.ip}`.",
                f"Read the banner safely (no flooding): "
                f"`nmap -p {svc.port} --script banner {svc.ip}`.",
                "Observe the chargen character stream in the script output, "
                "confirming the service answers unauthenticated requests.",
            ],
            impact=(
                "A reachable chargen service lets an attacker use the host as a "
                "reflector in amplification attacks and needlessly widens the "
                "host's exposed surface."),
            remediation=(
                "Disable the chargen service (and the other legacy inetd 'small "
                "services') on the host, and block the port at the network edge if "
                "it must remain."),
            # grab(): slice tool output around a marker for a compact evidence block.
            evidence=self.grab(out, "chargen"),
            references=[
                "https://nmap.org/nsedoc/scripts/banner.html",
            ],
        ))
        return findings
```

### 3. What the engine gives you

**Class attributes** you set:

| Attribute | Type | Meaning |
| --- | --- | --- |
| `name` | `str` | Unique module id (used by `--modules`, `--list-modules`, and on every `Finding`) |
| `ports` | `list[int]` | Ports this module claims |
| `proto` | `str` | `"tcp"` or `"udp"` |
| `service_hints` | `list[str]` | Optional nmap service-name substrings, so the module still matches on non-standard ports |

**Helpers** available on `self` (from `modules/base.py`):

| Helper | Use |
| --- | --- |
| `cfg(key, default=None)` | Read a config value from `settings.yaml` |
| `have(tool)` | `True` if a CLI tool is installed (gate your external commands) |
| `sh(cmd, timeout=None)` | Run an external command via the Runner; returns a result with `.out` / `.code` / `.ok` |
| `nmap(svc, scripts=..., script_args=..., sv=True, extra=..., timeout=...)` | Shared, pre-flagged Nmap invocation for the Service |
| `grab(text, marker, span=800)` | Slice tool output around a marker for evidence |
| `finding(...)` | Construct a `Finding` (fills in `module` and `affected` for you) |
| `note(service, reason)` | Record a coverage gap (missing tool, unreachable) so the report is honest about what wasn't tested |
| `log(msg)` | Emit a line to the live status board |
| `is_root` / `sudo(cmd)` | Root check / prepend `sudo -n` for raw-socket tools |

**`self.finding(...)` signature** — construct one Finding per issue:

```
finding(svc, title, description, cwe, cvss_score, cvss_vector,
        steps, impact, remediation,
        evidence="", references=None, affected=None)
```

The underlying `Finding` dataclass (`core/finding.py`) fields are: `title`,
`description`, `cwe`, `cvss_score` (float 0–10, CVSS v3.1), `cvss_vector`,
`steps_to_reproduce` (list of ordered imperative strings), `impact`,
`remediation`, `module`, `affected` (list of `"ip:port"`), `evidence`,
`references` (list), and `status` (`"Confirmed"` / `"Suspected"`). Severity is
**derived** from `cvss_score` — don't set it yourself.

Report quality matters: write real, runnable commands in `steps`, keep
`impact` and `remediation` specific and non-hand-wavy, and attach `evidence`
(via `grab`) so the finding is defensible.

### 4. Test your module

Discover it and confirm the engine sees it:

```bash
./run.sh --list-modules
```

Dispatch it against the sample scan **without executing anything** (dry-run
prints the exact external commands it *would* run — the fastest way to sanity
-check your logic and command construction):

```bash
./run.sh -i examples/sample.gnmap --modules chargen --dry-run
```

When that looks right, drop `--dry-run` to run it for real against a host you are
authorized to test.

---

## Network-scope modules

A few checks aren't tied to a single `ip:port` — they run once per engagement
against a network segment (e.g. LLMNR / NBT-NS / mDNS and IPv6 validation).
These subclass **`NetworkModule`** (`scope="network"`, `proto="net"`,
`requires_root=True`) instead of `BaseModule`, build findings with
`net_finding(...)` rather than `finding(...)`, and read the segment via
`self.iface()` / `self.subnet()`. They run only when the operator passes
`--net-attacks -I <iface>` and has root. See `modules/net_llmnr.py` and
`modules/net_ipv6.py` for the pattern — and note they are strictly
**passive / non-poisoning**.

---

## Coding style

- **Match the surrounding code.** Read a couple of neighboring modules
  (`modules/ntp.py` is a good reference) and mirror their structure, naming, and
  docstring style. Modules start with `from __future__ import annotations`.
- **Stdlib-first, dependencies minimal.** The core intentionally avoids heavy
  Python dependencies. Do not add a new third-party dependency for a module
  unless it is genuinely unavoidable — and if you must, raise it in the PR
  discussion first and add it to `requirements.txt`.
- **Fail soft, never crash the run.** Gate every external tool with `have(...)`,
  and record gaps with `note(...)` rather than raising. A missing tool should
  skip a check, not abort the engagement.
- **No false positives.** Only emit a `Finding` when the evidence actually
  supports it (see how `modules/ntp.py` requires real association data before
  flagging monlist). When detection is inferential, set `status="Suspected"`.
- **Keep it detection-only** — see [the hard requirement](#the-detection-only-rule-hard-requirement).

---

## Running the built-in checks

Before you open a PR, run the lightweight checks appropriate to what you touched.
These have no external dependencies:

```bash
# Python: syntax-compile everything you changed (or the whole tree)
python -m py_compile modules/chargen.py
python -m py_compile core/*.py modules/*.py web/*.py netpentest.py

# Bash: syntax-check the launchers you touched
bash -n run.sh
bash -n install.sh
bash -n netrik

# JavaScript (dashboard): syntax-check changed static JS
node --check web/static/dashboard.js
```

Then exercise the actual behavior:

```bash
./run.sh --list-modules                                   # your module appears
./run.sh -i examples/sample.gnmap --modules <name> --dry-run   # it dispatches cleanly
```

If you touched the Go scanner, `cd go/netrik-scan && go build ./...`. If you
changed report output, run a real scan against an authorized host and eyeball
`reports/<timestamp>/report.md` and `findings.json`.

---

## Commit & pull-request process

1. **Fork** the repo and create a topic branch:
   `git checkout -b module/chargen` or `fix/parser-udp-ports`.
2. **Keep the change focused.** One module or one fix per PR. Don't mix
   unrelated refactors into a feature.
3. **Commit messages:** a concise imperative subject line
   (e.g. `Add chargen (19/tcp) detection module`) and a body explaining *why* if
   it isn't obvious.
4. **Run the built-in checks** above and confirm `--list-modules` and a
   `--dry-run` pass locally.
5. **Open a PR** against the default branch. In the description, include:
   - what the module/change detects and the service/port it covers;
   - a short **safety statement** confirming the check is detection/validation
     only and performs no destructive or exploit action;
   - the CWE(s) and a note on how CVSS scores were derived, for new findings;
   - sample `--dry-run` output or a redacted finding excerpt as evidence.
6. Expect review feedback focused first on the safety model, then on
   correctness, false-positive resistance, and report quality.

By submitting a contribution you certify that it is your own work (or that you
have the right to submit it) and that it may be distributed under the project's
license.

---

## Code of Conduct & authorized use

Be respectful, professional, and constructive in issues, reviews, and
discussion. We follow the norms of the security community: assume good faith,
critique the code and not the person, and keep exchanges civil. Harassment or
abusive behavior is not tolerated, and maintainers may remove contributions or
contributors that violate these expectations.

**Authorized use is a condition of participation.** Netrik is built for
authorized penetration testing — run it only against systems you own or are
explicitly contracted to test. Do not contribute code, examples, issues, or test
data that encourage or demonstrate unauthorized access, and never attach scan
output, findings, or captures from systems you were not authorized to test.

---

## License

Netrik is released under the **MIT License**. By contributing, you agree that
your contributions are licensed under the same terms.

Maintained by **Harsh Bothra** ([@harsh-bothra](https://github.com/harsh-bothra),
hbothra22@gmail.com). Thanks for helping people *See Beyond the Network* —
safely.
