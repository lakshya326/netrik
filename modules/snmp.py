"""SNMP (161/udp) service checks."""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule
from core.finding import Finding

DEFAULT_COMMUNITIES = ["public", "private", "cisco", "manager", "community",
                       "admin", "default", "read", "write"]

# Community strings conventionally provisioned for read-write access. We only
# ever confirm that they *authenticate* (read); we never issue snmpset.
WRITE_COMMUNITIES = {"private", "write", "manager", "secret"}

# Extensive enumeration scripts run once a working community is known.
ENUM_SCRIPTS = ("snmp-info,snmp-sysdescr,snmp-interfaces,snmp-netstat,"
                "snmp-processes,snmp-win32-users,snmp-win32-shares,"
                "snmp-win32-software,snmp-win32-services")


class SNMPModule(BaseModule):
    name = "snmp"
    ports = [161]
    proto = "udp"
    service_hints = ["snmp"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        valid = []
        evidence = ""

        # 1) Brute default community strings with onesixtyone (needs a community file).
        wl = self.cfg("snmp_community_file")
        if self.have("onesixtyone") and wl:
            r = self.sh(["onesixtyone", "-c", wl, svc.ip], timeout=120)
            for line in r.out.splitlines():
                m = re.match(rf"{re.escape(svc.ip)}\s+\[(.+?)\]\s+(.*)", line)
                if m:
                    valid.append(m.group(1))
                    evidence += line + "\n"

        # 2) Fall back to snmpwalk with common strings (throttled). Collect every
        #    common community that authenticates so write-community detection works
        #    even without a community file.
        if not valid and self.have("snmpwalk"):
            for comm in DEFAULT_COMMUNITIES[:4]:
                rw = self.sh(["snmpwalk", "-v", "2c", "-c", comm, "-r", "1", "-t", "3",
                              svc.ip, "1.3.6.1.2.1.1"], timeout=40)
                if "STRING" in rw.out or "Timeticks" in rw.out or "sysDescr" in rw.out:
                    valid.append(comm)
                    evidence += rw.out[:400] + "\n"

        # 3) Nmap snmp-info as supplementary evidence (assumes the default "public").
        if not valid and self.have("nmap"):
            r = self.nmap(svc, scripts="snmp-info,snmp-sysdescr", sv=False, timeout=120)
            if re.search(r"snmp-info|sysDescr", r.out, re.I):
                valid.append("public")
                evidence = self.grab(r.out, "snmp", 600)

        if not valid:
            self.note(svc, "SNMP present but no default community accepted (or no SNMP tools)")
            self.log(f"{svc.ip}:{svc.port} snmp: no issues detected")
            return findings

        valid = sorted(set(valid))
        comm = valid[0]
        comms = ", ".join(valid)

        # 4) Default / guessable community string (existing check, preserved).
        findings.append(self.finding(
            svc,
            title="SNMP Accessible with Default/Guessable Community String",
            description=("SNMP (Simple Network Management Protocol) exposes device state through a "
                         "tree of MIB objects, and under SNMPv1 and v2c the sole access control is a "
                         "shared community string that behaves as a plaintext password. This agent "
                         "accepted default or trivially guessable community value(s): "
                         f"{comms}. "
                         "These are the factory defaults (\"public\" for read, \"private\" for "
                         "read-write) or common dictionary words that ship enabled on routers, "
                         "switches, printers, hypervisors and server SNMP daemons and are almost "
                         "never rotated after deployment. Because the community is unauthenticated "
                         "beyond the string itself and is brute-forced in seconds with a small "
                         "wordlist, any host that can send UDP/161 to the agent gains the same "
                         "visibility as a network administrator. Depending on the agent's access "
                         "model, read access exposes interfaces, routing and ARP tables, running "
                         "processes, installed software and (on Windows) local accounts, while a "
                         "write community can push configuration changes. This single "
                         "misconfiguration turns the SNMP agent into a free, unauthenticated "
                         "inventory and reconnaissance oracle for the host and its network "
                         "neighbourhood."),
            cwe="CWE-1188: Insecure Default Initialization / CWE-319: Cleartext Transmission",
            cvss_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            steps=[
                f"Confirm UDP/161 is open and answering: `nmap -sU -p161 -sV {svc.ip}`, and note "
                "the reported SNMP service/version in the output.",
                f"Brute default and dictionary community strings: `onesixtyone -c "
                f"/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt {svc.ip}` "
                f"(or `onesixtyone {svc.ip} public private`); every line the tool prints back is a "
                "community the agent accepted.",
                f"Confirm the guessed community actually authenticates by reading the system group: "
                f"`snmpwalk -v 2c -c {comm} {svc.ip} 1.3.6.1.2.1.1` — a populated sysDescr/sysName "
                "response proves the string is valid.",
                f"Enumerate broadly with the same string: `snmp-check -c {comm} {svc.ip}`, and "
                "observe system, interface, process and (on Windows) user/share data returned.",
                "Gauge blast radius by cataloguing which MIB trees respond (host resources, "
                "interfaces, hrSWRun, Windows LanMgr) without altering any value.",
                "Do NOT issue `snmpset`; if a write-convention community (e.g. `private`) also "
                "authenticated, record it and confirm its rights from the agent's access "
                "configuration rather than by writing.",
            ],
            impact="An attacker who reaches UDP/161 harvests a complete blueprint of the device "
                   "and its surroundings — hostname and OS, every interface and IP, the routing "
                   "and ARP tables that reveal adjacent subnets and hosts, listening services, "
                   "running processes and installed software versions ripe for CVE matching. On "
                   "Windows agents this frequently extends to enumerated local user accounts and "
                   "shares, feeding password-spray and lateral-movement campaigns. Because SNMP "
                   "community strings are commonly shared across an entire fleet of switches, "
                   "routers and servers, a single guessed string often unlocks read (and sometimes "
                   "write) access to dozens of devices. If a read-write community is in play, the "
                   "same access permits reconfiguring routing, disabling interfaces or exfiltrating "
                   "device configuration, escalating from disclosure to full network-device "
                   "takeover.",
            remediation=("Replace every default community string with a long, random, per-device "
                         "value and delete the factory `public`/`private` entries (on Cisco IOS, "
                         "`no snmp-server community public`). Prefer SNMPv3 configured for authPriv "
                         "(SHA/SHA-256 authentication plus AES privacy) so the credential is never "
                         "sent in the clear and per-user access is enforced. Bind the agent to a "
                         "dedicated management VLAN and apply an ACL (e.g. `snmp-server community "
                         "<str> RO <acl>`) so only the authorised NMS can query it, and keep "
                         "communities read-only unless write is genuinely required. Disable the "
                         "SNMP agent entirely on devices that are not actively monitored, and alert "
                         "on SNMP queries sourced from outside the management subnet."),
            evidence=evidence.strip()[:1000],
            references=[
                "https://cwe.mitre.org/data/definitions/1188.html",
                "https://nmap.org/nsedoc/scripts/snmp-info.html",
                "https://datatracker.ietf.org/doc/html/rfc3410",
            ],
        ))

        # 5) Cleartext SNMPv1/v2c community transport. Every probe above that
        #    succeeded used v1/v2c, so an accepted community confirms the agent
        #    speaks a cleartext version.
        findings.append(self.finding(
            svc,
            title="SNMP Community String Sent in Cleartext (v1/v2c)",
            description=("The agent responded to SNMPv1/v2c requests, and both of those protocol "
                         "versions provide no confidentiality and no message authentication: the "
                         "community string — the only credential — and every returned MIB value "
                         "travel inside plaintext UDP datagrams. There is no session, no nonce and "
                         "no integrity check, so the exact bytes of the community and the polled "
                         "data are visible to anyone who can observe the traffic. On a switched LAN "
                         "the attacker need not be inline; ARP or LLMNR/NBT-NS spoofing, a SPAN or "
                         "mirror port, a passive tap, or a compromised host on the same VLAN is "
                         "enough to capture the packets. Once the community string is sniffed it can "
                         "be replayed indefinitely to query the agent directly, and because the "
                         "same string is typically reused across a device fleet, one captured "
                         "packet can unlock the whole estate. Unlike SNMPv3, v1/v2c also cannot "
                         "detect tampering, so an on-path attacker can forge or alter responses as "
                         "well as read them."),
            cwe="CWE-319: Cleartext Transmission of Sensitive Information",
            cvss_score=5.3,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            steps=[
                f"Confirm the agent still answers legacy v2c (and therefore v1) by reading the "
                f"system group: `snmpwalk -v 2c -c {comm} {svc.ip} 1.3.6.1.2.1.1`.",
                f"On a host on the SNMP path, start a packet capture scoped to the agent: "
                f"`tcpdump -i <iface> -A host {svc.ip} and udp port 161`.",
                f"Re-issue the query (`snmpwalk -v 2c -c {comm} {svc.ip} 1.3.6.1.2.1.1`) and, in "
                "the capture, observe the community string appearing as a readable ASCII OCTET "
                "STRING inside the SNMP GetRequest.",
                "Confirm the returned MIB values (sysDescr, interface data) are equally readable in "
                "the response packets, proving neither the credential nor the data is encrypted.",
                f"Verify SNMPv3 is not being forced: a v3 authPriv probe against {svc.ip} failing "
                "while `-v 2c` succeeds confirms the agent still accepts the cleartext versions.",
                "Note whether the SNMP traffic crosses shared segments, trunk links or spans VLANs "
                "to gauge how many vantage points could sniff it.",
            ],
            impact="An attacker with any passive vantage point on the SNMP path — an ARP-spoofed "
                   "segment, a SPAN/mirror port, a network tap or a compromised host on the VLAN — "
                   "can lift the community string straight off the wire together with all polled "
                   "MIB data. The captured string is a permanent skeleton key: it can be replayed "
                   "at will to poll the agent directly, and because operators reuse the same "
                   "community across many switches, routers and servers, one intercepted packet "
                   "frequently grants read access to the entire managed fleet. The exposed MIB data "
                   "itself (topology, interfaces, ARP and routing tables, running processes) hands "
                   "the attacker a detailed network map for onward targeting. Where the sniffed "
                   "string is write-capable, the same disclosure enables device reconfiguration and "
                   "denial of service.",
            remediation=("Migrate the agent to SNMPv3 and require the authPriv security level "
                         "(`snmp-server group ... v3 priv`), pairing SHA/SHA-256 authentication "
                         "with AES privacy so neither the credential nor the data is exposed on the "
                         "wire. Where legacy v1/v2c cannot yet be retired, explicitly disable those "
                         "versions once v3 is in place and, in the interim, confine all SNMP to a "
                         "dedicated out-of-band management VLAN with an ACL so only the network "
                         "management station can reach UDP/161. Rotate community strings to long "
                         "random values and treat any previously sniffed string as compromised. Add "
                         "monitoring for SNMP traffic seen outside the management segment, which "
                         "indicates either misconfiguration or active interception."),
            evidence=evidence.strip()[:600],
            references=[
                "https://cwe.mitre.org/data/definitions/319.html",
                "https://datatracker.ietf.org/doc/html/rfc3414",
                "https://datatracker.ietf.org/doc/html/rfc3410",
            ],
        ))

        # 6) Extensive system enumeration via the full SNMP script set + snmp-check.
        enum_out = ""
        if self.have("nmap"):
            r = self.nmap(svc, scripts=ENUM_SCRIPTS,
                          script_args=f"snmpcommunity={comm}", sv=False, timeout=300)
            enum_out += r.out
        else:
            self.note(svc, "nmap not installed; extensive SNMP enumeration skipped")
        if self.have("snmp-check"):
            rc = self.sh(["snmp-check", "-c", comm, svc.ip], timeout=180)
            enum_out += "\n" + rc.out
        else:
            self.note(svc, "snmp-check not installed; supplementary enumeration skipped")

        if enum_out.strip():
            markers = {
                "network interfaces": r"snmp-interfaces|IP address:|interfaces:",
                "network connections": r"snmp-netstat|Network services|TCP\s+\d",
                "running processes": r"snmp-processes|Processes\b",
                "local user accounts": r"snmp-win32-users|User accounts",
                "network shares": r"snmp-win32-shares|Shares\b",
                "installed software": r"snmp-win32-software|Software components",
                "system services": r"snmp-win32-services|Services\b",
            }
            observed = [label for label, pat in markers.items()
                        if re.search(pat, enum_out, re.I)]
            if observed:
                sensitive = ("local user accounts" in observed
                             or "network shares" in observed)
                ev = (self.grab(enum_out, "snmp-win32-users")
                      or self.grab(enum_out, "User accounts")
                      or self.grab(enum_out, "snmp-win32-shares")
                      or self.grab(enum_out, "snmp-processes")
                      or self.grab(enum_out, "snmp-interfaces")
                      or enum_out.strip()[:900])
                findings.append(self.finding(
                    svc,
                    title="SNMP Information Disclosure (System Enumeration)",
                    description=("SNMP agents expose far more than link counters: standard MIBs "
                                 "such as HOST-RESOURCES-MIB, IP-MIB and the Windows LAN Manager "
                                 "MIB enumerate the operating system, running processes, installed "
                                 "software, network connections and, on Windows hosts, local "
                                 "accounts and shares. Under SNMPv1/v2c the agent performs no "
                                 "per-object authorization beyond the shared community string, so a "
                                 "single read community discloses every view the agent publishes. "
                                 "Using the working community string, this agent walked those MIBs "
                                 "and returned a structured inventory of the host and its network "
                                 "position — categories confirmed in this test: "
                                 + ", ".join(observed) + ". "
                                 + ("Crucially this includes Windows local user accounts and/or "
                                    "network shares (exposed through the LAN Manager and "
                                    "host-resources MIBs), handing an attacker real usernames to "
                                    "spray and share paths to target and directly fuelling "
                                    "credential-attack and lateral-movement chains." if sensitive else
                                    "This lets an unauthenticated attacker fingerprint the exact OS "
                                    "and software versions, enumerate listening services and active "
                                    "connections, and map the ARP and routing relationships that "
                                    "reveal neighbouring hosts and subnets — the raw material for "
                                    "precise onward targeting.")),
                    cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                    cvss_score=7.5 if sensitive else 5.3,
                    cvss_vector=("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" if sensitive
                                 else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                    steps=[
                        f"Confirm the community still authenticates: `snmpwalk -v 2c -c {comm} "
                        f"{svc.ip} 1.3.6.1.2.1.1` returns a populated system group.",
                        f"Run the full enumeration script set: `nmap -sU -p161 --script "
                        f"snmp-info,snmp-interfaces,snmp-netstat,snmp-processes,snmp-win32-users,"
                        f"snmp-win32-shares,snmp-win32-software,snmp-win32-services "
                        f"--script-args snmpcommunity={comm} {svc.ip}`.",
                        f"Cross-check with a second tool: `snmp-check -c {comm} {svc.ip}` should "
                        "reproduce the same host detail.",
                        f"Manually verify a sensitive branch by walking a specific OID, e.g. the "
                        f"interface table `snmpwalk -v 2c -c {comm} {svc.ip} 1.3.6.1.2.1.2.2` or "
                        f"the Windows account table `snmpwalk -v 2c -c {comm} {svc.ip} "
                        f"1.3.6.1.4.1.77.1.2.25`.",
                        "Gauge exposure by cataloguing which MIB trees answered — read-only "
                        "enumeration only, changing nothing.",
                        "Observe the returned data: " + ", ".join(observed) + ".",
                    ],
                    impact=("A complete, unauthenticated system inventory (interfaces, active "
                            "connections, running processes, installed software versions"
                            + (", plus local user accounts and network shares" if sensitive else "")
                            + ") is handed to anyone who can reach UDP/161, collapsing the "
                            "reconnaissance phase of an attack. Software and OS versions map "
                            "directly to public CVEs and matching exploits; enumerated processes "
                            "and services reveal what is worth attacking; ARP and routing data "
                            "expose adjacent hosts for pivoting. Where user accounts and shares are "
                            "disclosed, the attacker gains ready-made targets for password spraying "
                            "and share access, and the reused community typically repeats this "
                            "exposure across the whole device fleet."),
                    remediation=("Scope the agent to read-only and to the minimum MIB views "
                                 "required using view-based access control (on Cisco IOS, "
                                 "`snmp-server view` with `snmp-server group ... read <view>`), "
                                 "explicitly excluding the host-resources and Windows LAN Manager "
                                 "subtrees that leak users, shares, processes and software. On "
                                 "Windows, restrict the SNMP service's Accepted community names to "
                                 "read-only and limit accepted hosts. Migrate to SNMPv3 authPriv so "
                                 "access is authenticated and encrypted, and bind the agent by ACL "
                                 "to the network management station on a dedicated out-of-band "
                                 "management VLAN. Disable SNMP entirely on hosts that are not "
                                 "centrally monitored, and monitor for MIB walks originating "
                                 "outside the management subnet."),
                    evidence=ev.strip()[:1000],
                    references=[
                        "https://cwe.mitre.org/data/definitions/200.html",
                        "https://nmap.org/nsedoc/scripts/snmp-win32-users.html",
                        "https://datatracker.ietf.org/doc/html/rfc3415",
                    ],
                ))

        # 7) Writable community string — DETECTION ONLY. A community conventionally
        #    provisioned for write (private/write/manager/secret) authenticated. We
        #    do NOT run snmpset; write capability must be confirmed read-only.
        write_comms = sorted(set(valid) & WRITE_COMMUNITIES)
        if write_comms:
            wc = ", ".join(write_comms)
            findings.append(self.finding(
                svc,
                title="SNMP Writable Community String",
                description=(f"A community string conventionally provisioned for read-write access "
                             f"({wc}) successfully authenticated against the agent. In SNMPv1/v2c "
                             "the community both identifies the caller and sets its access rights, "
                             "and strings like `private`, `write`, `manager` and `secret` are the "
                             "vendor defaults for the read-write community — an agent that answers "
                             "them at all is very likely to honour SET operations. Read-write SNMP "
                             "is effectively remote configuration: depending on the device it "
                             "permits altering routing and interface state, rewriting ACLs, "
                             "changing the SNMP configuration itself, and on Cisco IOS even copying "
                             "the running config off-box via TFTP using the CISCO-CONFIG-COPY-MIB. "
                             "Because the community is unauthenticated cleartext, this write "
                             "capability is exposed to any host that can reach UDP/161. Consistent "
                             "with safe testing, this was NOT verified with `snmpset` — no write or "
                             "modify operation was attempted — so the write capability must be "
                             "confirmed by inspecting the agent's SNMP view/access (VACM) "
                             "configuration before it is relied upon."),
                cwe="CWE-732: Incorrect Permission Assignment for Critical Resource",
                cvss_score=8.1,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
                steps=[
                    f"Confirm the write-convention community authenticates for read: "
                    f"`snmpwalk -v 2c -c {write_comms[0]} {svc.ip} 1.3.6.1.2.1.1` returns the "
                    "system group.",
                    f"Identify the device type from sysDescr/sysObjectID (`snmpget -v 2c -c "
                    f"{write_comms[0]} {svc.ip} 1.3.6.1.2.1.1.1.0`) so its access model can be "
                    "checked against vendor documentation.",
                    "Determine the community's rights without modifying anything: on the device, "
                    "review the SNMP view/access (VACM) or `snmp-server community ... RW` "
                    "configuration, or the vendor's default-community documentation, to establish "
                    "whether the string is genuinely read-write.",
                    "Where administrative access to the device exists, confirm read-write by "
                    "observing the running configuration rather than by writing a value.",
                    "Do NOT run `snmpset` or any SET/DoS operation. Record the write-capable "
                    "community and report it to the system owner for verification and remediation.",
                ],
                impact=("If the community genuinely grants write access, an attacker who can reach "
                        "UDP/161 controls the device's configuration: they can alter routing and "
                        "interface state to reroute or blackhole traffic, weaken or remove ACLs, "
                        "change SNMP settings to entrench access, or trigger a config "
                        "download/upload to steal or replace the device configuration wholesale. On "
                        "core routing and switching gear this is a direct path to man-in-the-middle "
                        "positioning, large-scale outage, or full device takeover, and the same "
                        "reused write community frequently applies across the fleet. Even short of "
                        "a full SET, the confirmed authentication of a write-convention string "
                        "signals weak SNMP hardening that an attacker will pursue. The combination "
                        "of high integrity impact and unauthenticated network reach makes this "
                        "among the most serious SNMP exposures."),
                remediation=("Remove read-write community strings entirely where write access is "
                             "not operationally required — on Cisco IOS, `no snmp-server community "
                             "<str>` and re-add read-only with `snmp-server community <random> RO "
                             "<acl>`. Where write is genuinely needed, migrate to SNMPv3 authPriv "
                             "with a strong per-device credential and a write view scoped to only "
                             "the objects that must change, never the whole tree. Bind the agent by "
                             "ACL to the specific management station and confine it to an "
                             "out-of-band management VLAN so UDP/161 is unreachable from user "
                             "segments. Rotate any default or previously exposed community "
                             "immediately and treat it as compromised, and enable logging/alerting "
                             "on SNMP SET requests so unexpected writes are detected."),
                evidence=f"Authenticated write-convention community: {wc}",
                references=[
                    "https://cwe.mitre.org/data/definitions/732.html",
                    "https://nmap.org/nsedoc/scripts/snmp-info.html",
                    "https://nmap.org/nsedoc/scripts/snmp-ios-config.html",
                ],
            ))

        if not findings:
            self.log(f"{svc.ip}:{svc.port} snmp: no issues detected")
        return findings
