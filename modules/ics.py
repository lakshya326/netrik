"""ICS / SCADA protocol exposure checks: Modbus/TCP (502), BACnet (47808/udp),
Siemens S7 / ISO-TSAP (102).

SAFETY-CRITICAL. These modules are strictly detection / identification only.
They use read-only nmap NSE scripts (device/slave identification, info reads) and
never write coils or registers, never issue control/config functions, and never
send traffic that could disrupt a running process. Treat any positive result as
a signal to segment the OT network — do not probe further on production plant.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule

# References shared across the ICS modules.
_REF_CWE_306 = "https://cwe.mitre.org/data/definitions/306.html"
_REF_CWE_200 = "https://cwe.mitre.org/data/definitions/200.html"
_REF_ICS_SEG = ("https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-205a"
                " (CISA/NSA: reduce exposure across all internet-accessible OT/ICS)")


class ModbusModule(BaseModule):
    """Modbus/TCP endpoint identification (read function codes only)."""

    name = "modbus"
    ports = [502]
    proto = "tcp"
    service_hints = ["modbus", "mbap"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; Modbus checks skipped")
            return findings

        # modbus-discover uses read-only device/slave identification requests only.
        out = self.nmap(svc, scripts="modbus-discover").out

        got_data = re.search(r"modbus-discover", out, re.I) and re.search(
            r"sid 0x|Slave ID|Device identification|Positive response", out, re.I)
        if got_data:
            findings.append(self.finding(
                svc,
                title="Exposed Modbus/TCP ICS Endpoint",
                description=(
                    "This endpoint speaks Modbus/TCP — the Modbus Application Protocol carried "
                    "under an MBAP header on TCP 502 — and answers unauthenticated device/slave "
                    "identification requests. Modbus dates to 1979 and was designed for trusted "
                    "serial links; the later TCP encapsulation added no security, so the protocol "
                    "carries no authentication, no authorization, and no encryption whatsoever. "
                    "Every transaction is a bare function-code request against a unit/slave ID, so "
                    "any host that can open a socket to TCP 502 can enumerate responding units and "
                    "then issue standard read function codes (FC1 read coils, FC2 read discrete "
                    "inputs, FC3 read holding registers, FC4 read input registers) to pull the live "
                    "values driving physical process equipment. The same design leaves the write "
                    "function codes (FC5 write single coil, FC6 write single register, FC15/FC16 "
                    "write multiple) equally unauthenticated. Because the coil/register map "
                    "corresponds directly to real sensors and actuators — pump states, valve "
                    "positions, setpoints — read access alone leaks the process design, and the "
                    "endpoint's presence on a routable network puts a safety-critical PLC/RTU one "
                    "hop from the IT estate. This is a control device that should never be "
                    "reachable from a general user or IT network."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm the port is open and fingerprinted: `nmap -p {svc.port} -sV "
                    f"{svc.ip}` reports `modbus`, identifying an MBAP/Modbus-over-TCP server "
                    "rather than an unrelated listener on 502.",
                    f"Run the read-only identification script: "
                    f"`nmap -p {svc.port} --script modbus-discover {svc.ip}`, which walks unit "
                    "IDs and issues a Read Device Identification request.",
                    "Observe one or more responding slave/unit IDs and, where the device supports "
                    "it, the returned identification string (vendor, product code, revision) — "
                    "this confirms a live, addressable controller answering with no credential.",
                    "Manually verify by capturing the exchange in Wireshark: the MBAP header "
                    "carries transaction and unit IDs but no authentication field, and the server "
                    "replies with a Positive response to the anonymous request, proving no "
                    "credential is required.",
                    f"Gauge blast radius safely with discovery only (no scripts, no reads): "
                    f"`nmap -p 502 --open {svc.ip}/24` shows how many additional Modbus endpoints "
                    "share this segment and are reachable from the same vantage point.",
                    "Note the finding as identification only. Do NOT issue write function codes "
                    "(e.g. Write Single Coil/Register) or read at scale against production PLCs.",
                ],
                impact=(
                    "An unauthenticated actor with a route to TCP 502 can read the coil and "
                    "register map in real time, reconstructing the process logic — which pumps, "
                    "valves, motors, and interlocks exist and their current state — which is itself "
                    "sensitive intellectual property and a blueprint for a targeted attack. Because "
                    "Modbus draws no distinction between a read and a write at the authentication "
                    "layer, the same network position permits Write Single/Multiple Coil and "
                    "Register commands that force actuator states, override setpoints, or trip "
                    "safety interlocks, with direct physical, safety, and availability consequences "
                    "for the plant. A PLC reachable from the IT network is the classic pivot in ICS "
                    "incidents: an attacker who lands on an office host via phishing reaches OT with "
                    "no further credentials and can manipulate production. At scale, a single "
                    "flat-network exposure like this can place an entire production line or utility "
                    "process under external control."),
                remediation=(
                    "Enforce Purdue-model segmentation: place Modbus PLC/RTU devices in a "
                    "controlled OT cell behind an industrial DMZ/conduit so there is no routable "
                    "path from IT or user VLANs to TCP 502, and terminate SCADA/HMI polling in the "
                    "DMZ rather than exposing controllers directly. Restrict the port with "
                    "default-deny firewall allow-lists that permit only the specific engineering "
                    "workstations and SCADA/HMI hosts by IP, and front the segment with a "
                    "Modbus-aware firewall or ICS IDS that blocks write function codes "
                    "(FC5/FC6/FC15/FC16) from unauthorized sources and applies Zeek/Suricata ICS "
                    "signatures. Where the device or a protocol gateway supports it, migrate to "
                    "Modbus/TCP Security — the TLS-wrapped variant with X.509 client "
                    "authentication — and disable any function codes the application does not use. "
                    "Monitor for anomalous unit-ID scanning and unexpected write requests, and "
                    "treat any Modbus traffic crossing the IT/OT boundary as an incident."),
                evidence=self.grab(out, "modbus-discover", 700),
                references=[
                    _REF_CWE_306,
                    "https://nmap.org/nsedoc/scripts/modbus-discover.html",
                    _REF_ICS_SEG,
                ],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} modbus: no identification data returned")
        return findings


class BACnetModule(BaseModule):
    """BACnet device information exposure (read-only info query)."""

    name = "bacnet"
    ports = [47808]
    proto = "udp"
    service_hints = ["bacnet"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; BACnet checks skipped")
            return findings

        # bacnet-info issues read-only property requests (vendor/object/firmware).
        out = self.nmap(svc, scripts="bacnet-info").out

        got_data = re.search(r"bacnet-info", out, re.I) and re.search(
            r"Vendor|Object-identifier|Instance|Firmware|Application Software|Model Name",
            out, re.I)
        if got_data:
            findings.append(self.finding(
                svc,
                title="Exposed BACnet Device",
                description=(
                    "This device speaks BACnet/IP (ASHRAE Standard 135) — the dominant "
                    "building-automation protocol for HVAC, lighting, access control, energy "
                    "metering, and supervisory fire/life-safety functions — and answers "
                    "unauthenticated ReadProperty/ReadPropertyMultiple requests on UDP 47808 "
                    "(0xBAC0). BACnet was standardised in 1995 with no confidentiality or "
                    "authentication in the base protocol; every node on the network is implicitly "
                    "trusted, so a Who-Is/I-Am discovery followed by property reads returns the "
                    "vendor and model name, the object-identifier and device instance number, the "
                    "firmware and application-software revision, the device name, and often the "
                    "physical-location string the integrator configured. The protocol's object "
                    "model exposes every point — analog/binary inputs and outputs, setpoints, "
                    "schedules — as an addressable object, so read access maps the entire "
                    "mechanical plant. Because BACnet has no notion of a credential, the same "
                    "interface that discloses inventory also accepts WriteProperty; the standard "
                    "makes no distinction at the security layer. Reachability from a general "
                    "network therefore leaves a controller governing physical comfort and safety "
                    "systems directly addressable by any host."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the service: `nmap -sU -p {svc.port} -sV {svc.ip}` reports "
                    "`bacnet` on UDP 47808, distinguishing a real BACnet/IP stack from an "
                    "unrelated UDP listener.",
                    f"Run the read-only info script: "
                    f"`nmap -sU -p {svc.port} --script bacnet-info {svc.ip}`, which issues Who-Is "
                    "and ReadProperty requests against the device object.",
                    "Observe the returned properties — vendor and model name, firmware/software "
                    "version, object instance, device name and description/location — confirming "
                    "the controller answers property reads with no authentication.",
                    f"Manually verify with a BACnet explorer such as YABE or the `BAC0` Python "
                    f"library pointed at `{svc.ip}`: a Who-Is elicits an I-Am response and the "
                    "Device object's properties read back without any credential.",
                    "Gauge blast radius by sending a broadcast Who-Is from the same explorer and "
                    "counting how many controllers on the local segment answer with I-Am — this "
                    "reveals the full BAS device population reachable from here without reading or "
                    "writing any point.",
                    "Record the disclosed inventory data for the report; perform no WriteProperty "
                    "operations and no further probing of the building-automation controller.",
                ],
                impact=(
                    "The disclosed inventory — exact vendor, model, and firmware revision — lets an "
                    "attacker fingerprint the building-management system and match each controller "
                    "to known CVEs and default engineering passwords, turning a passive read into "
                    "a targeted exploit shortlist. The device name and location strings map the "
                    "physical facility (which controller runs which air handler, floor, or door), "
                    "intelligence useful for both cyber and physical intrusion. Because BACnet is "
                    "unauthenticated end to end, the same reachability that leaks this data permits "
                    "WriteProperty against setpoints, schedules, and binary outputs — an adjacent "
                    "attacker could manipulate HVAC, override lighting or access-control relays, or "
                    "disrupt the environmental controls protecting data-centre or laboratory "
                    "equipment. A BAS reachable from IT networks is also a quiet lateral-movement "
                    "foothold, since these controllers and their supervisors are frequently "
                    "unpatched and unmonitored."),
                remediation=(
                    "Segment the building-automation network onto its own VLAN with no routable "
                    "path from IT/user networks to UDP 47808, and terminate operator access at the "
                    "BAS supervisor/front-end rather than exposing field controllers directly. "
                    "Apply default-deny firewall allow-lists so only the BAS supervisor and "
                    "engineering workstations can reach the controllers, and disable BBMD (BACnet "
                    "Broadcast Management Device) forwarding across any untrusted boundary so "
                    "Who-Is broadcasts cannot cross segments. Where the equipment supports it, "
                    "migrate to BACnet/SC (Secure Connect, Addendum 135-2016bj), which wraps BACnet "
                    "in TLS with certificate-based device authentication, and set device/network "
                    "access passwords where the vendor provides them. Monitor the segment with a "
                    "protocol-aware IDS for unexpected WriteProperty and cross-segment Who-Is "
                    "traffic, and keep controller firmware current."),
                evidence=self.grab(out, "bacnet-info", 700),
                references=[
                    _REF_CWE_200,
                    "https://nmap.org/nsedoc/scripts/bacnet-info.html",
                    _REF_ICS_SEG,
                ],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} bacnet: no device info returned")
        return findings


class S7Module(BaseModule):
    """Siemens S7 (ISO-TSAP / S7comm) device identification (read-only)."""

    name = "s7comm"
    ports = [102]
    proto = "tcp"
    service_hints = ["iso-tsap", "s7"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; S7 checks skipped")
            return findings

        # s7-info reads SZL system-status identification blocks only (no writes).
        out = self.nmap(svc, scripts="s7-info").out

        got_data = re.search(r"s7-info", out, re.I) and re.search(
            r"Module|Basic Hardware|Version|Serial Number|Siemens|System Name", out, re.I)
        if got_data:
            findings.append(self.finding(
                svc,
                title="Exposed Siemens S7 (ISO-TSAP) PLC",
                description=(
                    "This device is a Siemens S7 PLC exposing the S7comm application protocol "
                    "tunnelled inside ISO-TSAP / COTP over TCP 102 (RFC 1006), and it answers "
                    "unauthenticated SZL (System Status List) identification reads. S7comm — used "
                    "by the S7-300/400 and, in its S7comm-plus form, the S7-1200/1500 families — "
                    "carries no authentication for these diagnostic functions in its base "
                    "configuration: after the COTP connect and the S7comm setup-communication "
                    "handshake, a client can request SZL sublists and receive the module/order "
                    "(MLFB) number, basic hardware revision, firmware version, serial number, plant "
                    "designation, and system name. Any host able to open TCP 102 can therefore "
                    "identify and interrogate the controller without credentials. On the S7-300/400 "
                    "the legacy protocol offers no cryptographic protection at all, and even where "
                    "an access-protection level is configured it is frequently left at the default "
                    "that permits full read/write. This is safety-critical plant equipment whose "
                    "reachability from IT or user networks is itself the core finding."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm the service: `nmap -p {svc.port} -sV {svc.ip}` reports "
                    "`iso-tsap` and, via version detection, a Siemens S7 CPU — distinguishing the "
                    "PLC from a generic ISO-TSAP listener.",
                    f"Run the read-only identification script: "
                    f"`nmap -p {svc.port} --script s7-info {svc.ip}`, which performs the "
                    "COTP/S7comm handshake and reads the SZL identification blocks.",
                    "Observe the SZL data returned — module/order (MLFB) number, basic hardware, "
                    "firmware version, serial number, plant identification and system name — "
                    "confirming the CPU answers diagnostic reads with no credential.",
                    f"Manually verify with a benign S7 client such as `plcscan {svc.ip}` (or the "
                    "Snap7 demo client reading only CPU/SZL info) and confirm the "
                    "setup-communication handshake completes and identification is returned "
                    "without authentication.",
                    f"Gauge blast radius with discovery only (no scripts): `nmap -p 102 --open "
                    f"{svc.ip}/24` enumerates how many additional S7/ISO-TSAP controllers share "
                    "the segment and are reachable from this position.",
                    "Record the device identity for the report. Do NOT issue STOP/RUN, block "
                    "up/download, or any write operation against the PLC.",
                ],
                impact=(
                    "The SZL identification pins the exact CPU model and firmware, letting an "
                    "attacker match the controller to specific S7comm/S7comm-plus weaknesses (the "
                    "S7-300/400 lack of authentication, replay of the S7-1200/1500 anti-replay "
                    "handshake, and the many Siemens SSA advisories) and to known engineering-tool "
                    "default passwords. On the classic S7-300/400 the protocol itself is "
                    "unauthenticated, so an attacker in this network position can attempt "
                    "control-plane operations — CPU STOP/RUN, or program block up/download to read "
                    "or alter the ladder/STL logic — directly threatening process safety and "
                    "availability. Manipulating PLC logic or forcing a stop can halt production, "
                    "damage equipment, or defeat physical safety interlocks, the class of impact "
                    "seen in real ICS attacks such as Stuxnet and TRITON. Because the PLC is "
                    "reachable from IT/user space, a single compromised office host becomes a "
                    "direct route to the plant floor with no additional credentials required."),
                remediation=(
                    "Enforce Purdue-model segmentation so S7 controllers sit in an OT cell behind "
                    "an industrial DMZ/conduit with no routable path from IT/user VLANs to TCP 102, "
                    "and terminate engineering and SCADA access in the DMZ. Apply default-deny "
                    "firewall allow-lists permitting only named engineering workstations and SCADA "
                    "hosts, and front the segment with an ICS-aware IDS/firewall that inspects "
                    "S7comm and blocks control-plane functions (STOP/RUN, block download) from "
                    "unauthorized sources. On the controller, raise the CPU protection level to at "
                    "least write protection (ideally read/write protection) and set the access "
                    "password, and on the S7-1200/1500 enable the S7 communication protection / "
                    "'PG/PC and HMI communication' hardening and keep firmware patched against "
                    "current Siemens advisories. Monitor OT traffic for unexpected "
                    "setup-communication from non-engineering hosts and any control-plane request, "
                    "and treat S7comm crossing the IT/OT boundary as an incident."),
                evidence=self.grab(out, "s7-info", 700),
                references=[
                    _REF_CWE_306,
                    "https://nmap.org/nsedoc/scripts/s7-info.html",
                    _REF_ICS_SEG,
                ],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} s7comm: no identification data returned")
        return findings
