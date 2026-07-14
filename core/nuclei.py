"""Run nuclei against discovered web targets using ONLY the curated template set.

Curation (tools/curate_nuclei_templates.py, run by install.sh) strips printer
templates that trigger physical prints, DoS/intrusive/fuzzing templates, and
other network-noisy templates. Nuclei is always pointed at the curated directory
(-t curated) and never at the default universal template store, with defensive
-exclude-tags / -exclude-id as a second safety net.
"""
from __future__ import annotations

import json
import os
import tempfile
from typing import List

from core import nuclei_curate
from core.finding import Finding

SEV_SCORE = {"critical": 9.8, "high": 8.1, "medium": 5.3, "low": 3.1, "info": 0.0, "unknown": 0.0}

# Belt-and-suspenders exclusions even within the curated set.
EXCLUDE_TAGS = "dos,intrusive,fuzz,fuzzing,printer,brute-force,misc"


def _default_curated_path() -> str:
    home = os.environ.get("NETPENTEST_HOME", "")
    return os.path.join(home, "nuclei-templates", "curated") if home else ""


def curated_dir(ctx) -> str:
    d = ctx.config.get("nuclei_templates_dir")
    if d and os.path.isdir(d):
        return d
    for cand in (_default_curated_path(),
                 os.path.expanduser("~/.netpentest/nuclei-templates/curated")):
        if cand and os.path.isdir(cand):
            return cand
    return ""


def ensure_curated(ctx) -> str:
    """Return the curated template dir, building it on demand if it is missing.

    Self-heals the caveat where install.sh could not curate offline: if the
    curated dir is absent but the nuclei source store exists, curate it now; if
    the store is absent, try `nuclei -update-templates` first, then curate.
    Returns "" (and records a clear note) only when it genuinely cannot build.
    """
    existing = curated_dir(ctx)
    if existing:
        return existing

    dest = ctx.config.get("nuclei_templates_dir") or _default_curated_path()
    if not dest:
        return ""
    home = os.environ.get("NETPENTEST_HOME", "")
    custom = os.path.join(home, "nuclei-templates", "custom") if home else ""

    src = nuclei_curate.find_source()
    if not src:
        # No template store yet — try to fetch it (needs network + nuclei binary).
        if ctx.runner.which("nuclei"):
            ctx.board.log("nuclei curated set missing; fetching templates "
                          "(`nuclei -update-templates`)...")
            ctx.runner.run(["nuclei", "-update-templates", "-disable-update-check"],
                           timeout=ctx.config.get("nuclei_update_timeout", 600))
            src = nuclei_curate.find_source()
    if not src:
        ctx.notes.append({"target": "web", "module": "nuclei",
                          "reason": "nuclei: template store unavailable (offline?); curated set "
                                    "not built. Fix: run `nuclei -update-templates` then "
                                    "`./run.sh --curate-nuclei`."})
        return ""

    ctx.board.log(f"building curated nuclei template set from {src} (one-time)...")
    stats = nuclei_curate.curate(src, dest, custom)
    if stats.get("ok"):
        ctx.board.log(f"curated {stats['kept']} nuclei templates "
                      f"(dropped printer/DoS/noise); ready.")
        return dest
    ctx.notes.append({"target": "web", "module": "nuclei",
                      "reason": f"nuclei: template curation failed ({stats.get('error', 'no templates kept')})."})
    return ""


def run_nuclei(ctx, targets: List[str]) -> List[Finding]:
    runner = ctx.runner
    if not targets or not runner.which("nuclei"):
        if targets:
            ctx.notes.append({"target": "web", "module": "nuclei",
                              "reason": "nuclei: binary not installed; skipped"})
        return []
    tdir = ensure_curated(ctx)
    if not tdir:
        return []   # ensure_curated already recorded a clear, actionable note

    base = os.environ.get("NETPENTEST_TMP") or tempfile.gettempdir()
    os.makedirs(base, exist_ok=True)
    tfd, tfile = tempfile.mkstemp(prefix="nuclei-targets-", suffix=".txt", dir=base)
    with os.fdopen(tfd, "w") as fh:
        fh.write("\n".join(sorted(set(targets))))
    ofd, ofile = tempfile.mkstemp(prefix="nuclei-out-", suffix=".jsonl", dir=base)
    os.close(ofd)

    rate = ctx.config.get("nuclei_rate_limit", 100)
    conc = ctx.config.get("nuclei_concurrency", 25)
    timeout = ctx.config.get("nuclei_timeout", 8)
    cmd = ["nuclei", "-l", tfile, "-t", tdir,
           "-jsonl", "-o", ofile,
           "-rate-limit", str(rate), "-c", str(conc), "-timeout", str(timeout),
           "-retries", "1", "-disable-update-check", "-no-color", "-silent",
           "-exclude-tags", EXCLUDE_TAGS]
    if ctx.config.get("nuclei_exclude_ids"):
        cmd += ["-exclude-id", ctx.config["nuclei_exclude_ids"]]
    if not ctx.config.get("nuclei_interactsh", False):
        cmd += ["-no-interactsh"]     # avoid external OOB infra on internal engagements
    runner.run(cmd, timeout=ctx.config.get("nuclei_run_timeout", 1800))

    findings = _parse(ofile)
    _rm(tfile)
    _rm(ofile)
    return findings


def _parse(ofile: str) -> List[Finding]:
    findings: List[Finding] = []
    try:
        with open(ofile) as fh:
            lines = fh.readlines()
    except OSError:
        return findings

    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = r.get("info", {})
        sev = (info.get("severity") or "unknown").lower()
        cls = info.get("classification") or {}
        cvss_score = cls.get("cvss-score") or SEV_SCORE.get(sev, 0.0)
        try:
            cvss_score = float(cvss_score)
        except (TypeError, ValueError):
            cvss_score = SEV_SCORE.get(sev, 0.0)
        cvss_vector = cls.get("cvss-metrics") or ""
        cwe_ids = cls.get("cwe-id") or []
        if isinstance(cwe_ids, list):
            cwe = ", ".join(str(c).upper() for c in cwe_ids) if cwe_ids else "CWE-1006: nuclei detection"
        else:
            cwe = str(cwe_ids).upper()
        tid = r.get("template-id", "")
        matched = r.get("matched-at") or r.get("host", "")
        extracted = r.get("extracted-results") or []
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        evidence = (f"template: {tid}\nmatched-at: {matched}\n"
                    f"matcher: {r.get('matcher-name', '')}\n"
                    + ("extracted: " + ", ".join(map(str, extracted)) if extracted else "")).strip()

        findings.append(Finding(
            title=f"{info.get('name', tid)} (nuclei: {tid})",
            description=(info.get("description") or
                         f"Nuclei template '{tid}' matched on the target.").strip(),
            cwe=cwe,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector or "n/a (nuclei-derived)",
            steps_to_reproduce=[
                f"Run the single curated template against the host: "
                f"`nuclei -u {matched} -id {tid} -t <curated-dir>`.",
                "Observe the template match in the output.",
                "Manually verify the underlying condition before reporting as confirmed.",
            ],
            impact=(f"Severity per nuclei: {sev}. Review the template reference for the concrete "
                    "impact of this exposure/vulnerability."),
            remediation=("Remediate per the referenced advisory: patch/upgrade the affected "
                         "component, remove the exposed resource, or apply the vendor fix."),
            module="nuclei",
            affected=[matched] if matched else [],
            evidence=evidence,
            references=refs if isinstance(refs, list) else [],
        ))
    return findings


def _rm(path):
    try:
        os.remove(path)
    except OSError:
        pass
