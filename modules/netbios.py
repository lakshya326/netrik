"""NetBIOS (137/udp, 139/tcp) name-service checks."""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule


class NetBIOSModule(BaseModule):
    name = "netbios"
    ports = [137]
    proto = "udp"
    service_hints = ["netbios-ns", "netbios"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        out = ""

        if self.have("nbtscan"):
            out = self.sh(["nbtscan", "-v", "-h", svc.ip], timeout=90).out
        if (not out.strip()) and self.have("nmap"):
            out = self.nmap(svc, scripts="nbstat", sv=False, timeout=180).out

        if not out.strip():
            self.note(svc, "no NetBIOS tooling (nbtscan/nmap) available")
            return findings

        # If we recovered any NetBIOS names/details, report the info exposure.
        if re.search(r"<(00|20|1c|1b|1d|1e)>|MAC|NetBIOS", out, re.I):
            has_domain = bool(re.search(r"<1c>|<1b>", out, re.I))
            findings.append(self.finding(
                svc,
                title="NetBIOS Name Service Information Disclosure",
                description=("This host has NetBIOS over TCP/IP (NBT) enabled and answers "
                             "unauthenticated NetBIOS Name Service queries on UDP 137, as defined "
                             "in RFC 1001/1002. A single NBSTAT node-status request returns the "
                             "host's full local name table: the 16-byte NetBIOS names with their "
                             "suffix bytes that encode role and service - `<00>` workstation, "
                             "`<20>` file/server service, `<1c>` domain controller or domain group, "
                             "`<1b>` domain master browser (PDC), `<1d>`/`<1e>` master/elected "
                             "browser - together with the workgroup or Active Directory domain name "
                             "and, on most implementations, the adapter's burned-in MAC address. "
                             "None of this requires authentication because NBT-NS was designed in "
                             "the flat-network LAN Manager era with no concept of confidentiality "
                             "or access control. Because the response cleanly labels the machine's "
                             "role (server, DC, browser master) and its domain membership, an "
                             "attacker on the internal network can fingerprint and prioritise "
                             "targets - locating domain controllers and file servers - without a "
                             "single credential. The same NBT-NS stack that answers these queries "
                             "also broadcasts name-resolution requests, which is exactly the "
                             "mechanism a Responder-style attacker abuses to poison and capture "
                             "NTLM authentication."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the host answers NetBIOS name service by probing UDP 137, e.g. `nmap -sU -p137 {svc.ip}`, and observe the port reported as `open` rather than `open|filtered`.",
                    f"Enumerate the name table with `nbtscan -v {svc.ip}` (or `nmap -sU -p137 --script nbstat {svc.ip}`), which issues an NBSTAT node-status request and dumps the returned names.",
                    "Observe the NetBIOS name table: computer name, "
                    + ("domain/workgroup, " if has_domain else "")
                    + "the registered services and the adapter MAC address, which confirms the host is disclosing its identity and role unauthenticated.",
                    "Map each name's trailing suffix byte to its role - `<00>` workstation, `<20>` file-server service, `<1c>`/`<1b>` domain controller or domain master browser, `<1d>`/`<1e>` browser master - to identify which responding hosts are DCs or file servers.",
                    f"Cross-verify from a second tool with `nmblookup -A {svc.ip}` (Samba) and confirm it returns the same name table, ruling out a false positive from a single scanner.",
                    "Gauge blast radius safely by sweeping the same NBSTAT query across the subnet with `nbtscan -r <subnet>/24` and noting how many hosts and how many distinct domains respond, without sending any spoofed or poisoned name registrations.",
                ],
                impact="The disclosed name table hands an attacker a free network map: computer "
                       "names, the Windows domain or workgroup, each host's role, and a MAC address "
                       "that reveals the NIC vendor and can seed VLAN or DHCP-based attacks. More "
                       "significantly, a host with NBT-NS enabled is one whose clients fall back to "
                       "NetBIOS name resolution when DNS lookups fail - an attacker running "
                       "Responder or Inveigh on the same broadcast domain answers those poisoned "
                       "queries, coerces the victim to authenticate, and captures NetNTLMv1/v2 "
                       "challenge-response hashes. Those hashes are cracked offline or relayed with "
                       "`ntlmrelayx` to any host that does not enforce SMB signing, yielding code "
                       "execution and lateral movement. Where the coerced account is privileged or "
                       "its password is reused, this chain escalates from passive information "
                       "disclosure to file-server access, credential harvesting, and ultimately "
                       "domain compromise.",
                remediation="Disable NetBIOS over TCP/IP on interfaces that do not need it by "
                            "selecting 'Disable NetBIOS over TCP/IP' in the adapter's WINS advanced "
                            "TCP/IP properties, or push it centrally via DHCP option 001 (the "
                            "'Microsoft Disable Netbios Option', value 2) so clients receive it "
                            "without touching each host. Eliminate the residual poisoning surface "
                            "by disabling LLMNR through the `Computer Configuration\\Administrative "
                            "Templates\\Network\\DNS Client\\Turn Off Multicast Name Resolution` "
                            "GPO and retiring WINS/NBT-NS name resolution where it is no longer "
                            "used. As defence-in-depth, enforce SMB signing via the 'Microsoft "
                            "network server/client: Digitally sign communications (always)' policies "
                            "so any hashes that are still coerced cannot be relayed, and segment "
                            "management VLANs so UDP 137 is unreachable from user subnets. Finally, "
                            "monitor for poisoning by alerting on hosts answering name queries for "
                            "names they do not own and on spikes in NetNTLM authentication to "
                            "unexpected destinations.",
                evidence=out[:900].strip(),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://www.thehacker.recipes/a-d/movement/mitm-and-coerced-authentications/llmnr-nbtns-poisoning",
                    "https://datatracker.ietf.org/doc/html/rfc1002",
                ],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} NetBIOS: no name data returned")
        return findings
