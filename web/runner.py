"""Workspace management + web-driven scan runner.

A workspace is an isolated engagement folder holding an uploaded/generated Nmap
result, the parsed services, and the findings report. Scans run in a background
thread: either nmap-then-modules (hosts-file mode) or parse-then-modules
(nmap-file mode). Progress is tracked in meta.json for the dashboard to poll.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Optional

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from core import parser as scan_parser   # noqa: E402
from core.finding import SEVERITY_ORDER  # noqa: E402

WS_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_LOCKS: dict = {}
_STATE: dict = {}          # in-memory live status per workspace
_GLOBAL_LOCK = threading.Lock()


def workspaces_root() -> str:
    root = os.environ.get("NETPENTEST_WORKSPACES") or os.path.join(ROOT, "workspaces")
    os.makedirs(root, exist_ok=True)
    return root


def safe_name(name: str) -> Optional[str]:
    name = (name or "").strip()
    return name if WS_NAME_RE.match(name) else None


def ws_dir(name: str) -> str:
    return os.path.join(workspaces_root(), name)


def _ws_lock(name: str) -> threading.Lock:
    with _GLOBAL_LOCK:
        if name not in _LOCKS:
            _LOCKS[name] = threading.Lock()
        return _LOCKS[name]


# --------------------------------------------------------------------------- #
# meta
# --------------------------------------------------------------------------- #
def _meta_path(name: str) -> str:
    return os.path.join(ws_dir(name), "meta.json")


def read_meta(name: str) -> dict:
    try:
        with open(_meta_path(name)) as fh:
            m = json.load(fh)
    except (OSError, json.JSONDecodeError):
        m = {}
    # Snapshot the shared live-state dict under the lock — never iterate it
    # unsynchronized (a concurrent writer adding a key would raise
    # "dictionary changed size during iteration").
    with _GLOBAL_LOCK:
        live = dict(_STATE.get(name) or {})
    if live:
        m.update(live)
    elif m.get("state") in ("queued", "nmap", "scanning"):
        # Persisted in-progress state but no live thread => the web server was
        # restarted mid-scan. Reconcile so the dashboard doesn't spin forever.
        m["state"] = "error"
        m["phase"] = "interrupted"
        m["error"] = "scan interrupted (web server restarted)"
    return m


def write_meta(name: str, updates: dict):
    d = ws_dir(name)
    os.makedirs(d, exist_ok=True)
    try:
        with open(_meta_path(name)) as fh:
            m = json.load(fh)
    except (OSError, json.JSONDecodeError):
        m = {}
    m.update(updates)
    tmp = _meta_path(name) + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(m, fh, indent=2)
    os.replace(tmp, _meta_path(name))


def _set_state(name: str, **kw):
    with _GLOBAL_LOCK:
        s = _STATE.setdefault(name, {})
        s.update(kw)
        s["updated"] = int(time.time())
    # persist coarse fields too
    write_meta(name, {k: kw[k] for k in kw if k in
                      ("state", "phase", "nmap_ran", "error", "generated", "scan_file")})


# --------------------------------------------------------------------------- #
# workspace lifecycle
# --------------------------------------------------------------------------- #
def create_workspace(name: str) -> dict:
    n = safe_name(name)
    if not n:
        return {"ok": False, "error": "invalid name (use letters, digits, _ or -)"}
    d = ws_dir(n)
    if os.path.exists(d):
        return {"ok": False, "error": "workspace already exists"}
    os.makedirs(os.path.join(d, "input"), exist_ok=True)
    os.makedirs(os.path.join(d, "reports"), exist_ok=True)
    write_meta(n, {"name": n, "created": int(time.time()), "state": "empty"})
    return {"ok": True, "name": n}


def list_workspaces() -> list:
    out = []
    for n in sorted(os.listdir(workspaces_root())):
        d = ws_dir(n)
        if not os.path.isdir(d) or not safe_name(n):
            continue
        meta = read_meta(n)
        summ = _summary(n)
        out.append({
            "name": n,
            "created": meta.get("created"),
            "state": meta.get("state", "empty"),
            "nmap_ran": meta.get("nmap_ran", False),
            "hosts": summ["hosts"],
            "services": summ["services"],
            "findings_total": summ["findings_total"],
            "severity": summ["severity"],
        })
    return out


def delete_workspace(name: str) -> dict:
    n = safe_name(name)
    if not n or not os.path.isdir(ws_dir(n)):
        return {"ok": False, "error": "no such workspace"}
    if _STATE.get(n, {}).get("state") in ("nmap", "scanning", "queued"):
        return {"ok": False, "error": "scan in progress"}
    shutil.rmtree(ws_dir(n))
    with _GLOBAL_LOCK:
        _STATE.pop(n, None)
    return {"ok": True}


# --------------------------------------------------------------------------- #
# scan
# --------------------------------------------------------------------------- #
def start_scan(name: str, saved_upload: str, mode: str, opts: dict) -> dict:
    n = safe_name(name)
    if not n or not os.path.isdir(ws_dir(n)):
        return {"ok": False, "error": "no such workspace"}
    if mode not in ("hosts", "nmap"):
        return {"ok": False, "error": "mode must be 'hosts' or 'nmap'"}
    if mode == "hosts" and not shutil.which("nmap"):
        return {"ok": False, "error": "nmap is not installed; use 'nmap file' mode instead"}

    # Atomic check-and-mark so two concurrent POST /scan requests cannot both
    # start a scan for the same workspace (the read and the mark must be one
    # critical section).
    with _GLOBAL_LOCK:
        if _STATE.get(n, {}).get("state") in ("queued", "nmap", "scanning"):
            return {"ok": False, "error": "a scan is already running in this workspace"}
        _STATE[n] = {"state": "queued", "phase": "queued",
                     "progress": {"done": 0, "total": 0}, "log_tail": "", "error": "",
                     "updated": int(time.time())}
    write_meta(n, {"state": "queued", "phase": "queued"})
    t = threading.Thread(target=_run_scan, args=(n, saved_upload, mode, opts), daemon=True)
    t.start()
    return {"ok": True, "state": "queued"}


def _run_scan(name: str, saved_upload: str, mode: str, opts: dict):
    lock = _ws_lock(name)
    with lock:
        logf = None

        def log(msg):
            if logf:
                logf.write(msg + "\n")
                logf.flush()
            with _GLOBAL_LOCK:
                s = _STATE.setdefault(name, {})
                tail = (s.get("log_tail", "") + msg + "\n").splitlines()[-40:]
                s["log_tail"] = "\n".join(tail)

        try:
            # Setup is inside the try so an unwritable reports dir / log file
            # surfaces as state='error' instead of leaving the workspace stuck.
            d = ws_dir(name)
            reports = os.path.join(d, "reports")
            os.makedirs(reports, exist_ok=True)
            log_path = os.path.join(d, "run.log")
            logf = open(log_path, "w")

            scan_file = os.path.join(d, "scan.xml")
            nmap_ran = False

            if mode == "hosts":
                _set_state(name, state="nmap", phase="running nmap discovery")
                log("[*] Running nmap host/service discovery...")
                rc = _run_nmap(saved_upload, os.path.join(d, "scan"), opts, log)
                # nmap -oA writes scan.xml
                if not os.path.exists(scan_file):
                    raise RuntimeError(f"nmap did not produce results (exit {rc}); see run.log")
                nmap_ran = True
            else:
                # nmap-file mode: keep original extension so the parser autodetects.
                ext = os.path.splitext(saved_upload)[1].lower() or ".gnmap"
                scan_file = os.path.join(d, "scan" + ext)
                shutil.copy2(saved_upload, scan_file)
                log(f"[*] Using supplied nmap file ({os.path.basename(scan_file)}); "
                    "skipping nmap scan.")

            _set_state(name, state="scanning", phase="running service modules",
                       nmap_ran=nmap_ran, scan_file=os.path.basename(scan_file))
            _run_modules(name, scan_file, reports, opts, log)

            latest = _latest_report(reports)
            _set_state(name, state="done", phase="complete", nmap_ran=nmap_ran,
                       generated=latest, scan_file=os.path.basename(scan_file))
            log("[+] Scan complete.")
        except Exception as e:
            log(f"[x] ERROR: {e}")
            _set_state(name, state="error", phase="error", error=str(e))
        finally:
            if logf:
                logf.close()


def _nmap_port_args(ports_raw, top_ports=1000) -> list:
    """Map the web 'ports' field to a valid nmap port spec. Always returns an
    explicit spec so nmap is never left silently at its defaults, and never lets
    the field inject extra flags (values flow only into -p)."""
    ports = (ports_raw or "").strip().lower()
    if ports in ("-", "-p-", "all", "full"):
        return ["-p-"]                                    # all 65535 ports
    if ports and re.fullmatch(r"\d+(-\d*)?(,\d+(-\d*)?)*", ports):
        return ["-p", ports]                              # explicit list/ranges e.g. 1-1024,3389
    return ["--top-ports", str(top_ports)]                # default / unrecognized


def _run_nmap(hosts_file: str, out_base: str, opts: dict, log) -> int:
    cmd = ["nmap", "-sV", "-Pn", "-T4", "--open", "-oX", out_base + ".xml",
           "-oN", out_base + ".nmap", "-oG", out_base + ".gnmap", "-iL", hosts_file]
    cmd += _nmap_port_args(opts.get("ports"), opts.get("top_ports", 1000))
    log("    " + " ".join(cmd))
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in p.stdout:
        line = line.rstrip()
        if line:
            log("    nmap| " + line)
    p.wait()
    return p.returncode


def _run_modules(name, scan_file, reports_dir, opts, log):
    py = sys.executable
    cmd = [py, os.path.join(ROOT, "netpentest.py"), "-i", scan_file,
           "-o", reports_dir, "--no-live"]
    if opts.get("creds"):
        cmd += ["--creds"]
    if not opts.get("nuclei", True):
        cmd += ["--no-nuclei"]
    if not opts.get("fuzz", True):
        cmd += ["--no-fuzz"]
    if opts.get("net") and opts.get("interface"):
        cmd += ["--net-attacks", "-I", opts["interface"]]
        if opts.get("subnet"):
            cmd += ["--subnet", opts["subnet"]]
    log("[*] " + " ".join(cmd))
    env = dict(os.environ)
    env["NETPENTEST_HOME"] = ROOT
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, env=env)
    prog_re = re.compile(r"progress (\d+)/(\d+)")
    for line in p.stdout:
        line = line.rstrip()
        if not line:
            continue
        log(line)
        m = prog_re.search(line)
        if m:
            _set_state(name, progress={"done": int(m.group(1)), "total": int(m.group(2))})
    p.wait()
    if p.returncode not in (0, 1):
        raise RuntimeError(f"module run exited {p.returncode}; see run.log")


def _latest_report(reports_dir: str) -> Optional[str]:
    if not os.path.isdir(reports_dir):
        return None
    subs = [os.path.join(reports_dir, x) for x in os.listdir(reports_dir)]
    subs = [s for s in subs if os.path.isdir(s) and os.path.exists(os.path.join(s, "findings.json"))]
    if not subs:
        return None
    return max(subs, key=os.path.getmtime)


# --------------------------------------------------------------------------- #
# data assembly for the dashboard
# --------------------------------------------------------------------------- #
def _find_scan_file(name: str) -> Optional[str]:
    d = ws_dir(name)
    for cand in ("scan.xml", "scan.gnmap", "scan.nmap"):
        p = os.path.join(d, cand)
        if os.path.exists(p):
            return p
    # any scan.* the parser understands
    for f in os.listdir(d):
        if f.startswith("scan.") and f.rsplit(".", 1)[-1] in ("xml", "gnmap", "nmap"):
            return os.path.join(d, f)
    return None


def _load_findings(name: str):
    latest = _latest_report(os.path.join(ws_dir(name), "reports"))
    if not latest:
        return [], []
    try:
        with open(os.path.join(latest, "findings.json")) as fh:
            data = json.load(fh)
        return data.get("findings", []), data.get("not_tested", [])
    except (OSError, json.JSONDecodeError):
        return [], []


def _ip_of(affected_entry: str) -> str:
    """Extract the IP/label from an 'ip:port' or bare-label affected entry."""
    if ":" in affected_entry:
        head = affected_entry.rsplit(":", 1)[0]
        return head
    return affected_entry


def _summary(name: str) -> dict:
    services = []
    sf = _find_scan_file(name)
    if sf:
        try:
            services = scan_parser.parse_file(sf)
        except Exception:
            services = []
    findings, _notes = _load_findings(name)
    sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        sev[f.get("severity", "Info")] = sev.get(f.get("severity", "Info"), 0) + 1
    return {"hosts": len({s.ip for s in services}), "services": len(services),
            "findings_total": len(findings), "severity": sev}


def build_data(name: str) -> dict:
    n = safe_name(name)
    if not n or not os.path.isdir(ws_dir(n)):
        return {"error": "no such workspace"}

    meta = read_meta(n)
    services_objs = []
    sf = _find_scan_file(n)
    if sf:
        try:
            services_objs = scan_parser.parse_file(sf)
        except Exception:
            services_objs = []

    findings, notes = _load_findings(n)
    # assign ids + affected_ips
    for i, f in enumerate(findings):
        f["id"] = i
        f["affected_ips"] = sorted({_ip_of(a) for a in f.get("affected", [])})

    # services with finding linkage
    services = []
    for s in services_objs:
        loc = f"{s.ip}:{s.port}"
        fids = [f["id"] for f in findings if loc in f.get("affected", [])]
        services.append({
            "ip": s.ip, "port": s.port, "proto": s.proto, "name": s.name,
            "product": s.product, "version": s.version, "banner": s.banner,
            "hostname": s.hostname, "finding_ids": fids,
        })

    # hosts grouping
    hosts_map: dict = {}
    for s in services:
        h = hosts_map.setdefault(s["ip"], {"ip": s["ip"], "hostname": s.get("hostname", ""),
                                           "services": [], "finding_ids": set()})
        h["services"].append(s)
        h["finding_ids"].update(s["finding_ids"])
    # also attach ip-scoped findings (e.g. host-level) by affected_ips
    for f in findings:
        for ip in f["affected_ips"]:
            if ip in hosts_map:
                hosts_map[ip]["finding_ids"].add(f["id"])

    hosts = []
    for ip, h in sorted(hosts_map.items()):
        fids = sorted(h["finding_ids"])
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for fid in fids:
            counts[findings[fid]["severity"]] = counts.get(findings[fid]["severity"], 0) + 1
        sev_max = next((s for s in ("Critical", "High", "Medium", "Low", "Info")
                        if counts.get(s)), "Info")
        hosts.append({"ip": ip, "hostname": h["hostname"], "services": h["services"],
                      "finding_ids": fids, "counts": counts, "severity_max": sev_max})

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.get("severity", "Info"), 9),
                                 -f.get("cvss_score", 0)))
    # re-id after sort so ids match order shown; rebuild linkage ids
    id_remap = {}
    for new_i, f in enumerate(findings):
        id_remap[f["id"]] = new_i
    for f in findings:
        f["id"] = id_remap[f["id"]]
    for s in services:
        s["finding_ids"] = sorted(id_remap[i] for i in s["finding_ids"])
    for h in hosts:
        h["finding_ids"] = sorted(id_remap[i] for i in h["finding_ids"])

    sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        sev[f.get("severity", "Info")] = sev.get(f.get("severity", "Info"), 0) + 1

    return {
        "workspace": n,
        "meta": meta,
        "summary": {"hosts": len(hosts), "services": len(services),
                    "findings_total": len(findings), "severity": sev},
        "hosts": hosts,
        "services": services,
        "findings": findings,
        "notes": notes,
    }


def report_paths(name: str):
    latest = _latest_report(os.path.join(ws_dir(name), "reports"))
    if not latest:
        return None, None
    md = os.path.join(latest, "report.md")
    js = os.path.join(latest, "findings.json")
    return (md if os.path.exists(md) else None), (js if os.path.exists(js) else None)


# --------------------------------------------------------------------------- #
# AI advisor (opt-in, bring-your-own key)
# --------------------------------------------------------------------------- #
def _load_settings() -> dict:
    """Load config/settings.yaml for AI defaults (tolerant if yaml is absent)."""
    try:
        import yaml  # optional; the lightweight web venv may not have it
        with open(os.path.join(ROOT, "config", "settings.yaml")) as fh:
            return yaml.safe_load(fh) or {}
    except Exception:
        return {}


def _ai_out_dir(name: str) -> str:
    """Where to write ai-analysis.* — alongside the latest report, else a
    dedicated per-workspace 'ai' folder (advisor run before any module scan)."""
    latest = _latest_report(os.path.join(ws_dir(name), "reports"))
    if latest:
        return latest
    d = os.path.join(ws_dir(name), "ai")
    os.makedirs(d, exist_ok=True)
    return d


def _ai_file(name: str, fname: str):
    """Most recent existing ai-analysis file across report dir + ai/ folder."""
    cands = []
    latest = _latest_report(os.path.join(ws_dir(name), "reports"))
    if latest:
        cands.append(os.path.join(latest, fname))
    cands.append(os.path.join(ws_dir(name), "ai", fname))
    existing = [c for c in cands if os.path.exists(c)]
    return max(existing, key=os.path.getmtime) if existing else None


def run_ai(name: str, opts: dict) -> dict:
    """Run the AI advisor for a workspace. The API key (opts['key']) is used for
    this one request only and is never written to disk."""
    n = safe_name(name)
    if not n or not os.path.isdir(ws_dir(n)):
        return {"ok": False, "error": "no such workspace"}
    sf = _find_scan_file(n)
    if not sf:
        return {"ok": False, "error": "no scan data in this workspace yet — run or upload a scan first"}
    try:
        services = scan_parser.parse_file(sf)
    except Exception as e:
        return {"ok": False, "error": f"could not parse scan file: {e}"}
    if not services:
        return {"ok": False, "error": "no open services parsed from the scan"}
    findings, _notes = _load_findings(n)

    try:
        from core import ai as ai_engine  # stdlib-only; lazy import
    except Exception as e:
        return {"ok": False, "error": f"AI module unavailable: {e}"}

    return ai_engine.run_advisor(
        services, findings, _ai_out_dir(n),
        provider=opts.get("provider"), model=opts.get("model"),
        api_key=opts.get("key"), base_url=opts.get("base_url"),
        cfg=_load_settings(), dry_run=bool(opts.get("dry_run")),
        scan_file=os.path.basename(sf), log=lambda _m: None)


def load_ai(name: str):
    p = _ai_file(name, "ai-analysis.json")
    if not p:
        return None
    try:
        with open(p) as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def ai_md_path(name: str):
    return _ai_file(name, "ai-analysis.md")
