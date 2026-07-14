"""Network printers (9100 / 515 / 631) — SAFE IDENTIFICATION ONLY.

This module proves that network-printer control ports are exposed to the LAN.
It is deliberately restricted to passive identification: an `nmap -sV` service
probe and, for CUPS/IPP, a single read-only HTTP GET of `/`.

It NEVER sends a print job, NEVER sends PJL, PostScript, or filesystem/PJL
commands, and does not run any printer/pjl NSE script that would spool data to
the device. Exposure of a raw-print or admin port is itself the finding; the
scary things an attacker *could* do over these ports (read the printer file
system, capture queued jobs, change NVRAM, cause a DoS) are described but were
never performed.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule

_UA = "NetPentestSweep"
_REACHABLE = re.compile(r"HTTP/|CUPS|IPP|Server:", re.I)


class PrinterModule(BaseModule):
    name = "printer"
    ports = [9100, 515, 631]
    proto = "tcp"
    service_hints = ["jetdirect", "pdl-datastream", "printer", "lpd", "ipp"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        port = svc.port

        # -sV ONLY — no scripts, and specifically no pjl/printer NSE that prints.
        out = ""
        if self.have("nmap"):
            out = self.nmap(svc).out
        else:
            self.note(svc, "nmap not installed; printer -sV identification skipped")

        open_here = bool(re.search(rf"{port}/tcp\s+open", out))

        # -- 1) Raw JetDirect / AppSocket / PDL raw-print port (9100) ---------
        raw = (port == 9100) or (
            port not in (515, 631)
            and bool(re.search(r"jetdirect|pdl-datastream|appsocket", out, re.I))
        )
        if raw and open_here:
            findings.append(self.finding(
                svc,
                title="Network Printer Raw Port (9100) Exposed",
                description=(
                    "This device exposes the raw print port (TCP 9100), variously branded "
                    "HP JetDirect, AppSocket, or PDL-datastream, directly to the network. "
                    "Port 9100 is not a print protocol so much as a bidirectional raw TCP "
                    "socket that pipes bytes straight into the printer's page-description and "
                    "job-control interpreters — PostScript, PCL, and crucially the Printer "
                    "Job Language (PJL). By design it has no authentication, no session "
                    "concept, and no access control whatsoever: whatever bytes arrive are fed "
                    "to the interpreter, and whatever the interpreter emits is returned on the "
                    "same socket, so an attacker gets a two-way channel to the device's "
                    "firmware. This surface exists because most enterprise printers ship with "
                    "9100 enabled by default and it is rarely firewalled off the user VLAN. "
                    "Over that channel PJL can read and write the on-device filesystem, "
                    "enable job retention to siphon future documents, and read or change NVRAM "
                    "and network settings, while malformed PostScript can hang the RIP or, on "
                    "some firmware, run code. Only safe identification was performed here (an "
                    "`nmap -sV` service probe); no print job, PJL, PostScript, or filesystem "
                    "command was ever sent to the device."),
                cwe="CWE-284: Improper Access Control",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm TCP {svc.port} is open and fingerprinted as a raw-print "
                    f"service: `nmap -p {svc.port} -sV {svc.ip}`.",
                    "Observe nmap report the service as `jetdirect`, `pdl-datastream`, or "
                    "`appsocket`, which identifies an unauthenticated raw page-description "
                    "socket rather than a brokered, authenticated print queue.",
                    f"Verify raw TCP reachability without transmitting any payload: "
                    f"`nc -vz {svc.ip} {svc.port}` returns `succeeded`/`open`, proving any LAN "
                    "host can establish a session to the interpreter.",
                    f"Read-only, determine the make/model to judge which languages the device "
                    f"speaks (PJL/PostScript vs. PCL-only): `snmpget -v2c -c public {svc.ip} "
                    f"1.3.6.1.2.1.1.1.0` returns the SNMP `sysDescr`, or read the banner from "
                    "the `-sV` output — neither touches the print channel.",
                    "Gauge blast radius by confirming the port answers from an ordinary user "
                    "subnet and not only a print-admin VLAN; reachability from general "
                    "workstations means every internal host — including malware on any "
                    "endpoint — can drive the device.",
                    "Do NOT send any data — exposure is proven by the reachable raw-print "
                    "port alone; no print job, PJL, or PostScript was submitted.",
                ],
                impact=(
                    "Any host on the LAN can drive this printer's raw interpreter with no "
                    "credentials. An attacker can issue PJL to enable job retention and then "
                    "quietly siphon every subsequent document — contracts, HR letters, "
                    "payroll, board packs — making the device a passive data-exfiltration "
                    "point in a segment that is rarely logged. PJL filesystem access "
                    "(`FSUPLOAD`/`FSDOWNLOAD`) exposes cached jobs, stored address books, and "
                    "the saved credentials used for scan-to-folder, scan-to-email, and "
                    "LDAP lookup, which are frequently domain accounts that unlock lateral "
                    "movement across file shares and Active Directory. By rewriting the "
                    "device's LDAP or SMTP server to an attacker-controlled host (a "
                    "\"pass-back\" attack) those credentials can be captured outright, while "
                    "malformed PostScript can loop the RIP for a denial of service or, on "
                    "vulnerable firmware, execute code and turn the printer into a persistent, "
                    "unmonitored, rarely-patched foothold inside the network."),
                remediation=(
                    "Place all printers on a dedicated print/management VLAN and permit "
                    "inbound TCP 9100 only from designated print servers via ACLs, so ordinary "
                    "user subnets cannot reach the raw port. Where printing is brokered through "
                    "IPP or a print server, disable raw 9100 printing on the device itself (on "
                    "HP JetDirect: Networking > Other Settings > disable the `Raw Print Port "
                    "(Port 9100)` / `Enabled Ports`). Set a device administrator and PJL "
                    "password to lock down PJL/NVRAM, disable unused management protocols "
                    "(Telnet, FTP, SNMPv1) and require SNMPv3, and keep printer firmware "
                    "patched. Add PJL/PostScript job accounting or SIEM visibility on the "
                    "print VLAN so anomalous raw sessions are detected."),
                evidence=self.grab(out, "9100/tcp", 200) or self.grab(out, "jetdirect", 200)
                or self.grab(out, f"{port}/tcp", 200),
                references=[
                    "https://cwe.mitre.org/data/definitions/284.html",
                    "http://hacking-printers.net/wiki/index.php/Port_9100_printing",
                    "https://github.com/RUB-NDS/PRET",
                ],
            ))

        # -- 2) Line Printer Daemon (LPD) port (515) --------------------------
        if port == 515 and open_here:
            findings.append(self.finding(
                svc,
                title="Line Printer Daemon (LPD) Port (515) Exposed",
                description=(
                    "This device exposes the Line Printer Daemon (TCP 515, LPD/LPR, RFC 1179) "
                    "to the network. LPD is a legacy spooling protocol in which a client opens "
                    "a TCP session, sends a single command byte and a queue name, then "
                    "transfers a control file (`cfA...`) describing the job and a data file "
                    "(`dfA...`) containing the payload. RFC 1179 specifies no authentication "
                    "at all: the requesting username is simply carried as a field inside the "
                    "attacker-supplied control file, and the only access control the standard "
                    "offers is an optional source-host check that is trivially spoofable on a "
                    "flat LAN. Because the queue name and control-file fields are parsed by "
                    "old, thin C implementations (BSD `lpd` and embedded firmware stacks), "
                    "this surface has a long history of remotely triggerable buffer overflows "
                    "in addition to the inherent lack of authorisation. Any host that can "
                    "reach the port can therefore enumerate queues, submit jobs under a forged "
                    "identity, and reach the parser. Only safe identification was performed "
                    "here (an `nmap -sV` service probe); no LPR print job, control file, or "
                    "queue command was ever submitted to the device."),
                cwe="CWE-284: Improper Access Control",
                cvss_score=3.7,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm TCP {svc.port} is open: `nmap -p {svc.port} -sV {svc.ip}`.",
                    "Observe the service fingerprinted as `printer` / LPD (Line Printer "
                    "Daemon, RFC 1179), an unauthenticated legacy spooler rather than an "
                    "authenticated IPP endpoint.",
                    f"Verify reachability without transmitting a job: `nc -vz {svc.ip} "
                    f"{svc.port}` reports the port open, proving any host can open an LPD "
                    "session.",
                    "Record the mechanism behind the exposure: RFC 1179 carries the "
                    "requesting username inside the client-supplied control file with no "
                    "verification, so any job's apparent owner is attacker-controlled and the "
                    "protocol enforces no authorisation.",
                    "Gauge blast radius by confirming the port answers from a general user "
                    "subnet rather than only a print-admin VLAN, indicating every workstation "
                    "(and any malware on it) can reach the spooler and its parser.",
                    "Do NOT queue any job — exposure is proven by the reachable LPD port "
                    "alone; no LPR job or control file was submitted.",
                ],
                impact=(
                    "An unauthenticated actor on the network can submit jobs to this spooler "
                    "while impersonating any user, enumerate and flush queues, and exhaust "
                    "spool storage to deny service. Because the username is forged in the "
                    "control file, an attacker can print convincingly forged documents that "
                    "appear to originate from trusted staff — a ready lever for fraud and "
                    "social engineering. More seriously, LPD parsers in embedded and legacy "
                    "stacks carry a documented history of remote buffer overflows in "
                    "queue-name and control-file handling (the classic BSD `lpd`/`rlpr` "
                    "class of bugs), so a reachable daemon can escalate from nuisance to "
                    "remote code execution on the printer or, worse, on a shared print "
                    "server. A compromised print server is a high-value pivot: it typically "
                    "stores service credentials and has network reach to every printer and to "
                    "the file shares behind scan-to-folder, enabling broad lateral movement."),
                remediation=(
                    "Restrict TCP 515 to a dedicated printing/management VLAN and permit it "
                    "only from authorised print servers via ACLs, keeping it off all general "
                    "user subnets. Disable LPD on the device where printing is brokered "
                    "through a modern print server (on HP JetDirect: Networking > disable `LPD "
                    "Printing`), and standardise on authenticated, encrypted IPPS (TCP 631 over "
                    "TLS with Basic/Kerberos auth) instead of LPR. Keep printer and "
                    "print-server firmware patched to close known LPD parser CVEs, disable "
                    "other unused protocols, and log spooler activity so spoofed submissions "
                    "and malformed control files are visible to monitoring."),
                evidence=self.grab(out, "515/tcp", 200) or self.grab(out, f"{port}/tcp", 200),
                references=[
                    "https://cwe.mitre.org/data/definitions/284.html",
                    "https://datatracker.ietf.org/doc/html/rfc1179",
                    "http://hacking-printers.net/wiki/index.php/Main_Page",
                ],
            ))

        # -- 3) CUPS / IPP printer admin interface (631) ----------------------
        ipp = (port == 631) or (
            port not in (9100, 515)
            and bool(re.search(r"\bipp\b|cups", out, re.I))
        )
        if ipp:
            if not (self.have("curl") or self.have("nmap")):
                self.note(svc, "curl/nmap not installed; IPP/CUPS admin check skipped")
            else:
                curl_out = ""
                if self.have("curl"):
                    r = self.sh(["curl", "-sik", "--max-time", "15", "-A", _UA,
                                 f"http://{svc.ip}:{port}/"])
                    curl_out = r.out or ""
                    if not _REACHABLE.search(curl_out):
                        r2 = self.sh(["curl", "-sik", "--max-time", "15", "-A", _UA,
                                      f"https://{svc.ip}:{port}/"])
                        if r2.out and _REACHABLE.search(r2.out):
                            curl_out = r2.out
                reachable = bool(_REACHABLE.search(curl_out)) or (
                    open_here and bool(re.search(r"\bipp\b|cups", out, re.I)))
                if reachable:
                    findings.append(self.finding(
                        svc,
                        title="CUPS/IPP Printer Admin Interface Exposed",
                        description=(
                            "The CUPS/IPP printing service (TCP 631) and its web "
                            "administration interface are reachable from the network. IPP is "
                            "an HTTP-based protocol — printer operations are `POST` requests "
                            "carrying `application/ipp` bodies — and CUPS layers a full "
                            "web admin UI on the same port for adding printers, editing "
                            "queues, and changing server configuration. A read-only HTTP GET "
                            "of `/` returned the CUPS/IPP interface, confirming the management "
                            "surface is exposed beyond the print-admin segment; by default "
                            "CUPS is expected to `Listen localhost:631` and restrict its "
                            "`Location /admin` blocks, so reachability from the wider LAN "
                            "indicates the `Listen`/`Allow` directives have been loosened. "
                            "This matters because the CUPS/cups-browsed IPP stack was shown in "
                            "2024 (CVE-2024-47076/47175/47176/47177) to be exploitable for "
                            "remote command execution when a crafted printer is added and a "
                            "job is printed, so an exposed IPP endpoint is an active attack "
                            "surface rather than a passive banner. Only safe identification "
                            "was performed here (an `nmap -sV` probe and a single read-only "
                            "HTTP GET); no print job was submitted and no printer, queue, or "
                            "CUPS configuration was changed."),
                        cwe="CWE-284: Improper Access Control",
                        cvss_score=5.3,
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        steps=[
                            f"Confirm the port and service: `nmap -p {svc.port} -sV "
                            f"{svc.ip}` (reports `ipp` / CUPS).",
                            f"Fetch the root page read-only: "
                            f"`curl -sik http://{svc.ip}:{svc.port}/`.",
                            "Observe a CUPS/IPP web interface response (e.g. a `Server: "
                            "CUPS/...` response header or the CUPS admin HTML), which confirms "
                            "the management surface answers to this host.",
                            f"Check whether administrative pages require authentication with a "
                            f"read-only request: `curl -sik http://{svc.ip}:{svc.port}/admin` "
                            "returning `200` with admin HTML — rather than `401 Unauthorized` "
                            "— shows the management surface is unauthenticated.",
                            "Gauge blast radius by confirming the interface responds from a "
                            "general user subnet rather than only the print-admin VLAN, and "
                            "note the CUPS version from the `Server` header to check it against "
                            "the 2024 cups-browsed RCE advisories.",
                            "Only read-only GET requests were performed — no print job was "
                            "submitted and no printer/queue/CUPS configuration was changed.",
                        ],
                        impact=(
                            "An attacker on the network can reach the CUPS/IPP management "
                            "interface and, at minimum, enumerate printers and queues — job "
                            "metadata such as document titles and submitting usernames leaks "
                            "sensitive information on its own. If administration is not locked "
                            "down, they can add or alter a printer whose backend pipes every "
                            "job to an attacker host (silent job capture) or point the device's "
                            "LDAP/SMB scan-to-folder settings at a rogue server to harvest the "
                            "domain credentials it authenticates with (a pass-back attack). "
                            "Most seriously, on unpatched systems the 2024 cups-browsed / "
                            "libcupsfilters chain (CVE-2024-47076/47175/47176/47177) turns a "
                            "reachable IPP service into remote command execution as the "
                            "printing user once a crafted printer is added and a job prints — "
                            "so this exposure is a direct foothold on the underlying Unix host "
                            "and a lateral-movement launchpad, not merely a printer nuisance."),
                        remediation=(
                            "Bind CUPS to the loopback or the print-server segment only "
                            "(`Listen localhost:631` or a specific admin interface) and lock "
                            "down the `Location /` and `Location /admin` blocks with `Order "
                            "deny,allow` plus `Allow from` limited to authorised admin hosts. "
                            "Require authentication on administrative operations (`AuthType "
                            "Default`, `Require user @SYSTEM`) and firewall TCP 631 — and UDP "
                            "631 used by cups-browsed — away from general user networks. "
                            "Disable cups-browsed where automatic remote-printer discovery is "
                            "not needed (`BrowseRemoteProtocols none`) and patch CUPS/"
                            "cups-browsed to versions that fix CVE-2024-47076/47175/47176/"
                            "47177. Keep firmware and packages current and monitor the print "
                            "segment for unexpected printer additions or configuration changes."),
                        evidence=(self.grab(curl_out, "Server:", 300)
                                  or curl_out[:400].strip()
                                  or self.grab(out, "631/tcp", 200)),
                        references=[
                            "https://cwe.mitre.org/data/definitions/284.html",
                            "https://www.cups.org/doc/security.html",
                            "https://www.evilsocket.net/2024/09/26/Attacking-UNIX-systems-via-CUPS-Part-I/",
                        ],
                    ))

        if not findings:
            self.log(f"{loc} printer: no issues detected")
        return findings
