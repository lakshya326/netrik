"""Curated nuclei template builder (importable + CLI-backing).

Builds a curated, SAFE template set from the full nuclei store, dropping printer
templates that trigger physical prints, DoS/intrusive/fuzzing/brute-force
templates, and other network-noisy categories. Used both by
tools/curate_nuclei_templates.py (CLI) and by core/nuclei.py (lazy on-demand
curation) so the curated set is always available and never a fragile gap.
"""
from __future__ import annotations

import os
import shutil

KEEP_TOP = {"http", "network", "dns", "ssl", "javascript"}

PRINTER_TOKENS = [
    "printer", "jetdirect", "pjl", "postscript", "/cups", "ipp-", "raw-print",
    "9100", "ricoh", "xerox", "kyocera", "lexmark", "brother-", "konica",
    "bizhub", "sindoh", "sharp-mfp", "oki-", "pcl", "printers/",
]

DENY_DIR_TOKENS = [
    "/dos/", "/fuzzing/", "/headless/", "/dast/", "/workflows/", "/helpers/",
    "/code/", "/cloud/",
]

DENY_TAGS = {
    "dos", "fuzz", "fuzzing", "intrusive", "printer", "brute-force",
    "bruteforce", "stress", "misc", "amplification",
}

# Common locations the nuclei template store is downloaded to.
SOURCE_CANDIDATES = [
    os.path.expanduser("~/nuclei-templates"),
    os.path.expanduser("~/.local/nuclei-templates"),
    os.path.expanduser("~/.config/nuclei/templates"),
]


def find_source() -> str:
    for c in SOURCE_CANDIDATES:
        if os.path.isdir(c) and any(f.endswith((".yaml", ".yml"))
                                    for _r, _d, fs in os.walk(c) for f in fs[:1]):
            return c
    # any candidate that exists at all
    for c in SOURCE_CANDIDATES:
        if os.path.isdir(c):
            return c
    return ""


def read_meta(path: str):
    tags, severity, tid = set(), "", ""
    try:
        with open(path, "r", errors="replace") as fh:
            head = fh.read(6000)
    except OSError:
        return tags, severity, tid
    for line in head.splitlines():
        s = line.strip()
        if not tid and s.startswith("id:"):
            tid = s.split(":", 1)[1].strip().strip('"\'')
        elif s.startswith("tags:"):
            raw = s.split(":", 1)[1].strip().strip('"\'[]')
            tags |= {t.strip().lower() for t in raw.split(",") if t.strip()}
        elif s.startswith("severity:"):
            severity = s.split(":", 1)[1].strip().strip('"\'').lower()
    return tags, severity, tid


def should_keep(rel: str, tags: set, tid: str):
    low = "/" + rel.replace("\\", "/").lower()
    top = rel.replace("\\", "/").split("/", 1)[0]
    if top not in KEEP_TOP:
        return False, "category"
    if any(tok in low or tok in tid.lower() for tok in PRINTER_TOKENS):
        return False, "printer"
    if any(tok in low for tok in DENY_DIR_TOKENS):
        return False, "noisy-dir"
    if tags & DENY_TAGS:
        return False, "deny-tag"
    return True, "keep"


def curate(src: str, dest: str, custom: str = "") -> dict:
    """Copy the safe/quality subset of templates from src into dest. Returns stats."""
    if not os.path.isdir(src):
        return {"ok": False, "error": f"source not found: {src}", "kept": 0}

    if os.path.isdir(dest):
        shutil.rmtree(dest)
    os.makedirs(dest, exist_ok=True)

    kept = 0
    reasons = {"printer": 0, "noisy-dir": 0, "deny-tag": 0, "category": 0}
    sev_counts: dict = {}

    for root, _dirs, files in os.walk(src):
        for fn in files:
            if not fn.endswith((".yaml", ".yml")):
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, src)
            tags, severity, tid = read_meta(full)
            keep, reason = should_keep(rel, tags, tid)
            if not keep:
                reasons[reason] = reasons.get(reason, 0) + 1
                continue
            dst = os.path.join(dest, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(full, dst)
            kept += 1
            sev_counts[severity or "unknown"] = sev_counts.get(severity or "unknown", 0) + 1

    custom_count = 0
    if custom and os.path.isdir(custom):
        for root, _dirs, files in os.walk(custom):
            for fn in files:
                if fn.endswith((".yaml", ".yml")):
                    s = os.path.join(root, fn)
                    d = os.path.join(dest, "custom", os.path.relpath(s, custom))
                    os.makedirs(os.path.dirname(d), exist_ok=True)
                    shutil.copy2(s, d)
                    custom_count += 1

    with open(os.path.join(dest, "_CURATION.txt"), "w") as fh:
        fh.write(f"kept={kept} custom={custom_count} dropped={reasons}\nseverity={sev_counts}\n")

    return {"ok": kept > 0, "kept": kept, "custom": custom_count,
            "dropped": reasons, "severity": sev_counts, "src": src, "dest": dest}
