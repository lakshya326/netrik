"""Render Finding objects into Markdown + JSON reports.

Report layout per finding (as requested):
  Title, Description, CWE, CVSS, Steps to Reproduce, Impact, Remediation
Plus an executive summary table and a coverage / not-tested section.
"""
from __future__ import annotations

import json
import os
from collections import OrderedDict
from datetime import datetime
from typing import List

from .finding import SEVERITY_ORDER, Finding


def _copy(f: Finding) -> Finding:
    return Finding(
        title=f.title, description=f.description, cwe=f.cwe,
        cvss_score=f.cvss_score, cvss_vector=f.cvss_vector,
        steps_to_reproduce=list(f.steps_to_reproduce), impact=f.impact,
        remediation=f.remediation, module=f.module, affected=list(f.affected),
        evidence=f.evidence, references=list(f.references), status=f.status,
    )


def _merge_findings(findings: List[Finding]) -> List[Finding]:
    """Merge the same issue reported on multiple hosts, then sort by severity."""
    merged: "OrderedDict[str, Finding]" = OrderedDict()
    for f in findings:
        if f.dedup_key in merged:
            m = merged[f.dedup_key]
            for a in f.affected:
                if a not in m.affected:
                    m.affected.append(a)
            if f.evidence and len(m.evidence) < 8000:
                tag = ", ".join(f.affected)
                m.evidence += f"\n\n----- {tag} -----\n{f.evidence}"
        else:
            merged[f.dedup_key] = _copy(f)
    return sorted(merged.values(),
                  key=lambda x: (SEVERITY_ORDER.get(x.severity, 9), -x.cvss_score))


def _fence(text: str, limit: int = 4000) -> str:
    text = (text or "").rstrip()
    if len(text) > limit:
        text = text[:limit] + "\n... [truncated]"
    return "```\n" + text + "\n```"


def write_reports(findings: List[Finding], notes: List[dict], scan_file: str,
                  out_dir: str) -> dict:
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = os.path.join(out_dir, ts)
    os.makedirs(run_dir, exist_ok=True)

    merged = _merge_findings(findings)
    md_path = os.path.join(run_dir, "report.md")
    json_path = os.path.join(run_dir, "findings.json")

    with open(md_path, "w") as fh:
        fh.write(_markdown(merged, notes, scan_file, ts))

    with open(json_path, "w") as fh:
        json.dump({"generated": ts, "scan_file": scan_file,
                   "findings": [f.to_dict() for f in merged],
                   "not_tested": notes}, fh, indent=2)

    return {"dir": run_dir, "markdown": md_path, "json": json_path,
            "count": len(merged), "findings": merged}


def _markdown(findings: List[Finding], notes, scan_file, ts) -> str:
    sev_counts: dict = {}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    lines: List[str] = []
    lines.append("# Netrik — Internal Network Penetration Test — Findings Report")
    lines.append("")
    lines.append("*See Beyond the Network.*")
    lines.append("")
    lines.append(f"- **Generated:** {ts}")
    lines.append(f"- **Source scan:** `{scan_file}`")
    lines.append(f"- **Total findings:** {len(findings)}")
    lines.append("")

    lines.append("## Severity Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in ("Critical", "High", "Medium", "Low", "Info"):
        lines.append(f"| {sev} | {sev_counts.get(sev, 0)} |")
    lines.append("")

    lines.append("## Findings Index")
    lines.append("")
    lines.append("| # | Severity | CVSS | Title | Affected hosts |")
    lines.append("|---|----------|------|-------|----------------|")
    for i, f in enumerate(findings, 1):
        lines.append(f"| {i} | {f.severity} | {f.cvss_score:.1f} | {f.title} | {len(f.affected)} |")
    lines.append("")

    lines.append("## Detailed Findings")
    lines.append("")
    for i, f in enumerate(findings, 1):
        lines.append(f"### {i}. [{f.severity}] {f.title}")
        lines.append("")
        lines.append(f"**Affected assets ({len(f.affected)}):** " +
                     ", ".join(f"`{a}`" for a in f.affected))
        lines.append("")
        lines.append("**Description:**")
        lines.append("")
        lines.append(f.description.strip())
        lines.append("")
        lines.append(f"**CWE:** {f.cwe}")
        lines.append("")
        lines.append(f"**CVSS:** {f.cvss_score:.1f} ({f.severity}) — `{f.cvss_vector}`")
        lines.append("")
        lines.append("**Steps to Reproduce:**")
        lines.append("")
        for n, step in enumerate(f.steps_to_reproduce, 1):
            lines.append(f"{n}. {step}")
        lines.append("")
        lines.append("**Impact:**")
        lines.append("")
        lines.append(f.impact.strip())
        lines.append("")
        lines.append("**Remediation:**")
        lines.append("")
        lines.append(f.remediation.strip())
        lines.append("")
        if f.evidence:
            lines.append("**Evidence:**")
            lines.append("")
            lines.append(_fence(f.evidence))
            lines.append("")
        if f.references:
            lines.append("**References:**")
            lines.append("")
            for ref in f.references:
                lines.append(f"- {ref}")
            lines.append("")
        lines.append("---")
        lines.append("")

    if notes:
        lines.append("## Coverage Notes / Not Tested")
        lines.append("")
        lines.append("| Target | Reason |")
        lines.append("|--------|--------|")
        for n in notes:
            lines.append(f"| `{n['target']}` | {n['reason']} |")
        lines.append("")

    return "\n".join(lines)
