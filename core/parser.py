"""Parse Nmap output files (.gnmap, .nmap, .xml) into a flat list of Services.

The orchestrator consumes Service objects and dispatches each to the modules
that handle its port / protocol.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List

# Prefer defusedxml to neutralise XXE / billion-laughs when parsing scan XML.
try:
    import defusedxml.ElementTree as ET  # type: ignore
    _XML_SAFE = True
except ImportError:  # pragma: no cover - fallback when defusedxml is missing
    import xml.etree.ElementTree as ET  # noqa: S405  (see _parse_xml guard)
    _XML_SAFE = False


@dataclass
class Service:
    ip: str
    port: int
    proto: str            # "tcp" | "udp"
    name: str = ""        # nmap service name, e.g. "ftp"
    product: str = ""     # e.g. "vsftpd"
    version: str = ""     # e.g. "2.3.4"
    extrainfo: str = ""
    hostname: str = ""

    @property
    def banner(self) -> str:
        return " ".join(p for p in (self.product, self.version, self.extrainfo) if p).strip()

    @property
    def key(self) -> str:
        return f"{self.ip}:{self.port}/{self.proto}"


def parse_file(path: str) -> List[Service]:
    """Auto-detect the file type from extension / content and parse it."""
    with open(path, "r", errors="replace") as fh:
        text = fh.read()

    lower = path.lower()
    if lower.endswith(".xml") or text.lstrip().startswith("<?xml"):
        return _parse_xml(text)
    if lower.endswith(".gnmap") or "Host: " in text and "Ports:" in text:
        return _parse_gnmap(text)
    return _parse_nmap(text)


# --------------------------------------------------------------------------- #
# Greppable output  (nmap -oG)
# --------------------------------------------------------------------------- #
def _parse_gnmap(text: str) -> List[Service]:
    services: List[Service] = []
    for line in text.splitlines():
        if not line.startswith("Host:") or "Ports:" not in line:
            continue
        # Host: 10.0.0.5 (host.local)\tPorts: 21/open/tcp//ftp//vsftpd 2.3.4/, ...
        m_ip = re.match(r"Host:\s+(\S+)\s+\(([^)]*)\)", line)
        if not m_ip:
            continue
        ip, hostname = m_ip.group(1), m_ip.group(2)
        ports_blob = line.split("Ports:", 1)[1].split("\t")[0]
        for entry in ports_blob.split(","):
            fields = entry.strip().split("/")
            # port / state / proto / owner / service / rpc_info / version_info
            if len(fields) < 5:
                continue
            port, state, proto, _owner, name = fields[0], fields[1], fields[2], fields[3], fields[4]
            if state != "open":
                continue
            version_info = fields[6] if len(fields) > 6 else ""
            product, version, extra = _split_version(version_info)
            try:
                services.append(Service(ip, int(port), proto, name.strip(),
                                        product, version, extra, hostname.strip()))
            except ValueError:
                continue
    return services


def _split_version(version_info: str):
    """gnmap crams product/version/extrainfo together; best-effort split."""
    version_info = version_info.strip()
    if not version_info:
        return "", "", ""
    m = re.match(r"^(\D+?)\s+(\d[\w.\-]*)\s*(.*)$", version_info)
    if m:
        return m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
    return version_info, "", ""


# --------------------------------------------------------------------------- #
# Normal human-readable output  (nmap -oN / .nmap)
# --------------------------------------------------------------------------- #
def _parse_nmap(text: str) -> List[Service]:
    services: List[Service] = []
    current_ip = None
    current_host = ""
    port_re = re.compile(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)\s*(.*)$")

    for line in text.splitlines():
        rep = re.match(r"Nmap scan report for (.+)", line)
        if rep:
            target = rep.group(1).strip()
            m = re.match(r"(.+?)\s+\(([\d.]+|[0-9a-fA-F:]+)\)$", target)
            if m:
                current_host, current_ip = m.group(1), m.group(2)
            else:
                current_ip, current_host = target, ""
            continue

        pm = port_re.match(line.strip())
        if pm and current_ip:
            port, proto, state, name, version_info = pm.groups()
            if state != "open":
                continue
            product, version, extra = _split_version(version_info)
            services.append(Service(current_ip, int(port), proto, name,
                                    product, version, extra, current_host))
    return services


# --------------------------------------------------------------------------- #
# XML output  (nmap -oX)  — most reliable, supported as a bonus
# --------------------------------------------------------------------------- #
def _parse_xml(text: str) -> List[Service]:
    services: List[Service] = []
    if not _XML_SAFE:
        # defusedxml unavailable: strip DOCTYPE/entity declarations before parsing
        # so a malicious scan file cannot trigger XXE / entity expansion.
        text = re.sub(r"<!DOCTYPE[^>]*(\[[^\]]*\])?[^>]*>", "", text, flags=re.I | re.S)
        text = re.sub(r"<!ENTITY[^>]*>", "", text, flags=re.I)
    root = ET.fromstring(text)
    for host in root.findall("host"):
        addr_el = host.find("address[@addrtype='ipv4']") or host.find("address")
        if addr_el is None:
            continue
        ip = addr_el.get("addr", "")
        hn_el = host.find("hostnames/hostname")
        hostname = hn_el.get("name", "") if hn_el is not None else ""
        for port in host.findall("ports/port"):
            state_el = port.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            proto = port.get("protocol", "tcp")
            portid = int(port.get("portid"))
            svc_el = port.find("service")
            name = product = version = extra = ""
            if svc_el is not None:
                name = svc_el.get("name", "")
                product = svc_el.get("product", "")
                version = svc_el.get("version", "")
                extra = svc_el.get("extrainfo", "")
            services.append(Service(ip, portid, proto, name, product, version, extra, hostname))
    return services
