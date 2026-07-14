"""Base class every service module inherits from.

A module declares the ports/protocol it handles and implements `run(service)`,
returning a list of Finding objects. Helpers below keep individual modules short
and consistent (nmap invocation, tool detection, finding construction).
"""
from __future__ import annotations

import os
from typing import List

from core.finding import Finding
from core.parser import Service


class BaseModule:
    name: str = "base"
    ports: List[int] = []
    proto: str = "tcp"
    scope: str = "service"              # "service" (per ip:port) or "network" (per engagement)
    requires_root: bool = False
    service_hints: List[str] = []       # nmap service-name substrings for odd ports

    def __init__(self, ctx):
        self.ctx = ctx

    # -- config / tools ----------------------------------------------------- #
    def cfg(self, key: str, default=None):
        return self.ctx.config.get(key, default)

    def have(self, tool: str) -> bool:
        return self.ctx.runner.which(tool)

    def sh(self, cmd, timeout: int = None):
        return self.ctx.runner.run(cmd, timeout or self.cfg("cmd_timeout", 300))

    @property
    def is_root(self) -> bool:
        try:
            return os.geteuid() == 0
        except AttributeError:      # non-POSIX
            return False

    def sudo(self, cmd: list) -> list:
        """Prepend sudo -n for tools that need raw sockets/root, unless already root."""
        if self.is_root or not self.cfg("allow_sudo", True):
            return cmd
        return ["sudo", "-n"] + cmd

    def log(self, msg: str):
        self.ctx.board.log(f"[{self.name}] {msg}")

    def note(self, service: Service, reason: str):
        self.ctx.add_note(service, f"{self.name}: {reason}")

    # -- shared nmap helper ------------------------------------------------- #
    def nmap(self, svc: Service, scripts: str = None, script_args: str = None,
             sv: bool = True, extra: list = None, timeout: int = None):
        cmd = ["nmap", "-Pn", "-n", "--host-timeout", str(self.cfg("host_timeout", "4m"))]
        max_rate = self.cfg("nmap_max_rate")
        if max_rate:
            cmd += ["--max-rate", str(max_rate)]
        cmd += ["-p", str(svc.port)]
        if svc.proto == "udp":
            cmd += ["-sU"]
        if sv:
            cmd += ["-sV"]
        if scripts:
            cmd += ["--script", scripts]
        if script_args:
            cmd += ["--script-args", script_args]
        if extra:
            cmd += extra
        cmd += [svc.ip]
        return self.sh(cmd, timeout or self.cfg("nmap_timeout", 420))

    # -- finding factory ---------------------------------------------------- #
    def finding(self, svc: Service, title, description, cwe, cvss_score,
                cvss_vector, steps, impact, remediation, evidence="",
                references=None, affected=None) -> Finding:
        if affected is None:
            affected = [f"{svc.ip}:{svc.port}" if svc.port else svc.ip]
        return Finding(
            title=title,
            description=description,
            cwe=cwe,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            steps_to_reproduce=steps,
            impact=impact,
            remediation=remediation,
            module=self.name,
            affected=affected,
            evidence=evidence,
            references=references or [],
        )

    # -- credential testing gate ------------------------------------------- #
    @property
    def creds_enabled(self) -> bool:
        return bool(self.cfg("creds", False))

    @staticmethod
    def grab(text: str, marker: str, span: int = 800) -> str:
        """Return a slice of tool output around a marker, for evidence blocks."""
        idx = text.lower().find(marker.lower())
        if idx == -1:
            return ""
        return text[max(0, idx - 40): idx + span].strip()

    def run(self, svc: Service) -> List[Finding]:
        raise NotImplementedError


class NetworkModule(BaseModule):
    """Base for engagement-scope checks that are not tied to a single ip:port.

    These run once per engagement against a network segment / interface (e.g.
    LLMNR/NBT-NS/mDNS poisoning validation, IPv6/mitm6 validation). The
    orchestrator invokes `run(svc)` once with a synthetic Service whose `.ip`
    carries the subnet label and whose `.extrainfo` carries the interface.
    Most require root; keep them detection/validation-only and non-poisoning.
    """
    scope = "network"
    proto = "net"
    ports: List[int] = []
    requires_root = True

    def iface(self) -> str:
        return self.cfg("interface") or ""

    def subnet(self) -> str:
        return self.cfg("subnet") or ""

    def net_finding(self, title, description, cwe, cvss_score, cvss_vector,
                    steps, impact, remediation, evidence="", references=None) -> Finding:
        label = self.subnet() or self.iface() or "network-segment"
        return Finding(
            title=title, description=description, cwe=cwe, cvss_score=cvss_score,
            cvss_vector=cvss_vector, steps_to_reproduce=steps, impact=impact,
            remediation=remediation, module=self.name, affected=[label],
            evidence=evidence, references=references or [],
        )
