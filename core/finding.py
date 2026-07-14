"""Finding data model and severity helpers.

A Finding is the atomic unit of the report. Every module emits Finding objects
and the reporter renders them into the required layout:
Title, Description, CWE, CVSS, Steps to Reproduce, Impact, Remediation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

# Ordering used when sorting the report (Critical first).
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

SEVERITY_COLOR = {
    "Critical": "bold white on red",
    "High": "bold red",
    "Medium": "yellow",
    "Low": "cyan",
    "Info": "dim",
}


def severity_from_cvss(score) -> str:
    """Map a CVSS v3.1 base score to a qualitative severity band."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "Info"
    if s <= 0:
        return "Info"
    if s < 4.0:
        return "Low"
    if s < 7.0:
        return "Medium"
    if s < 9.0:
        return "High"
    return "Critical"


@dataclass
class Finding:
    """A single security issue discovered against one or more hosts."""

    title: str
    description: str
    cwe: str                       # e.g. "CWE-319: Cleartext Transmission of Sensitive Information"
    cvss_score: float              # CVSS v3.1 base score, 0.0 - 10.0
    cvss_vector: str               # e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    steps_to_reproduce: List[str]  # ordered, imperative steps ("Run ...", "Observe ...")
    impact: str
    remediation: str
    module: str = ""
    affected: List[str] = field(default_factory=list)  # ["10.0.0.5:21", ...]
    evidence: str = ""             # raw tool output proving the issue
    references: List[str] = field(default_factory=list)
    status: str = "Confirmed"      # "Confirmed" | "Suspected" (per report-writing skill)

    @property
    def severity(self) -> str:
        return severity_from_cvss(self.cvss_score)

    # A stable identity used to merge the same issue found on many hosts.
    @property
    def dedup_key(self) -> str:
        return f"{self.module}::{self.title}"

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cwe": self.cwe,
            "module": self.module,
            "affected": self.affected,
            "description": self.description,
            "steps_to_reproduce": self.steps_to_reproduce,
            "impact": self.impact,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "references": self.references,
        }
