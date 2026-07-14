"""Directory / content fuzzing helper for web services (ffuf, feroxbuster).

Rate-limited and bounded. Returns discovered entries; the HTTP module decides
which are worth reporting (sensitive paths, admin panels, backups, etc.).
"""
from __future__ import annotations

import json
import os
import tempfile
from typing import List


def _scratch(prefix: str) -> str:
    base = os.environ.get("NETPENTEST_TMP") or tempfile.gettempdir()
    os.makedirs(base, exist_ok=True)
    fd, path = tempfile.mkstemp(prefix=prefix, suffix=".json", dir=base)
    os.close(fd)
    return path


def dirfuzz(ctx, base_url: str) -> List[dict]:
    """Run a bounded, rate-limited content-discovery pass. Returns entries:
    [{"path": "/admin", "url": ..., "status": 200, "length": 1234}, ...]."""
    runner = ctx.runner
    cfg = ctx.config
    wl = cfg.get("dirfuzz_wordlist")
    if not wl or not os.path.exists(wl):
        return []
    rate = cfg.get("dirfuzz_rate", 60)
    threads = cfg.get("dirfuzz_threads", 20)
    timeout = cfg.get("dirfuzz_timeout", 8)
    exts = cfg.get("dirfuzz_extensions", "")
    match_codes = cfg.get("dirfuzz_match_codes", "200,204,301,302,307,401,403,405,500")
    max_time = cfg.get("dirfuzz_max_time", 180)

    if runner.which("ffuf"):
        return _ffuf(runner, base_url, wl, rate, threads, timeout, exts, match_codes, max_time)
    if runner.which("feroxbuster"):
        return _ferox(runner, base_url, wl, rate, threads, timeout, exts, max_time)
    return []


def _ffuf(runner, base_url, wl, rate, threads, timeout, exts, match_codes, max_time):
    out = _scratch("ffuf-")
    url = base_url.rstrip("/") + "/FUZZ"
    cmd = ["ffuf", "-u", url, "-w", wl, "-mc", match_codes, "-t", str(threads),
           "-rate", str(rate), "-timeout", str(timeout), "-maxtime", str(max_time),
           "-ac", "-of", "json", "-o", out, "-s"]
    if exts:
        cmd += ["-e", exts]
    runner.run(cmd, timeout=max_time + 60)
    entries = []
    try:
        with open(out) as fh:
            data = json.load(fh)
        for r in data.get("results", []):
            entries.append({
                "path": "/" + r.get("input", {}).get("FUZZ", "").lstrip("/"),
                "url": r.get("url", ""),
                "status": r.get("status", 0),
                "length": r.get("length", 0),
            })
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    finally:
        _rm(out)
    return entries


def _ferox(runner, base_url, wl, rate, threads, timeout, exts, max_time):
    out = _scratch("ferox-")
    cmd = ["feroxbuster", "-u", base_url, "-w", wl, "-t", str(threads),
           "--rate-limit", str(rate), "-T", str(timeout), "--json",
           "--silent", "-o", out, "-n"]  # -n = no recursion (bounded)
    if exts:
        cmd += ["-x", exts]
    runner.run(cmd, timeout=max_time + 60)
    entries = []
    try:
        with open(out) as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if r.get("type") == "response":
                    entries.append({
                        "path": r.get("path", ""),
                        "url": r.get("url", ""),
                        "status": r.get("status", 0),
                        "length": r.get("content_length", 0),
                    })
    except OSError:
        pass
    finally:
        _rm(out)
    return entries


def _rm(path):
    try:
        os.remove(path)
    except OSError:
        pass
