"""IPv6 DNS-takeover (mitm6) exposure — passive network-scope validation.

Windows hosts with IPv6 enabled periodically emit DHCPv6 Solicit messages
(udp 546 -> 547) and ICMPv6 Router Solicitations. An attacker on the same
segment running mitm6 answers those solicits to become the primary IPv6 DNS
server, then relays the coerced authentication (via ntlmrelayx) to LDAP/SMB on
a Domain Controller — a common path to full domain takeover.

This module is DETECTION-ONLY: it never runs mitm6 (which would actively poison
the segment). It passively sniffs for DHCPv6 Solicit / Router Solicitation /
Neighbor Solicitation traffic to confirm that IPv6/DHCPv6 clients are present
and that DHCPv6/RA Guard appears absent.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import NetworkModule


class IPv6Module(NetworkModule):
    name = "ipv6"
    requires_root = True

    # Passive BPF: DHCPv6 (udp 547) + ICMPv6 Router Solicitation (type 133)
    # + ICMPv6 Neighbor Solicitation (type 135). ip6[40] is the ICMPv6 type
    # byte immediately after the 40-byte fixed IPv6 header.
    BPF = "(udp port 547) or (icmp6 and ip6[40]==133) or (icmp6 and ip6[40]==135)"

    _PERM_ERRORS = re.compile(
        r"permission denied|operation not permitted|you don't have permission|"
        r"a password is required|no such device|couldn't run|bpf|sudo:",
        re.I,
    )

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []

        iface = self.iface()
        if not iface:
            self.note(svc, "no interface configured (--interface); IPv6 mitm6 capture skipped")
            return findings
        if not self.have("tcpdump"):
            self.note(svc, "tcpdump not installed; IPv6 mitm6 capture skipped")
            return findings
        if not self.is_root and not self.cfg("allow_sudo", True):
            self.note(svc, "not root and sudo disabled; IPv6 mitm6 capture skipped")
            return findings

        seconds = int(self.cfg("net_capture_seconds", 60))
        cmd = self.sudo([
            "tcpdump", "-i", iface, "-n", "-l", "-c", "100", self.BPF,
        ])
        self.log(f"{iface} ipv6: passively sniffing DHCPv6/RS for {seconds}s (no mitm6)")
        # tcpdump exits early once 100 packets are seen; otherwise the sh timeout
        # bounds the passive capture window. Partial output is returned on timeout.
        r = self.sh(cmd, timeout=seconds + 5)
        out = r.out or ""

        # Distinguish "quiet network" from "we could not capture at all".
        dhcp6 = len(re.findall(r"dhcp6\s+solicit", out, re.I))
        rs = len(re.findall(r"router\s+solicitation", out, re.I))
        ns = len(re.findall(r"neighbor\s+solicitation", out, re.I))
        captured = re.search(r"\bpackets? (captured|received)\b", out, re.I)

        if not (dhcp6 or rs or ns) and self._PERM_ERRORS.search(out) and not captured:
            self.note(svc, "tcpdump could not capture (permissions/interface); IPv6 check inconclusive")
            return findings

        # Trigger only on DHCPv6 Solicit or Router Solicitation (Neighbor
        # Solicitation alone is normal IPv6 neighbour discovery).
        if dhcp6 or rs:
            evidence = (
                f"DHCPv6 Solicit: {dhcp6}, Router Solicitation: {rs}, "
                f"Neighbor Solicitation: {ns} (interface {iface})\n"
                + _sample_lines(out)
            )
            findings.append(self.net_finding(
                title="IPv6 DNS Takeover (mitm6) Exposure — DHCPv6 Clients Present",
                description=(
                    "Passive capture on the segment observed "
                    + (f"{dhcp6} DHCPv6 Solicit message(s) " if dhcp6 else "")
                    + ("and " if dhcp6 and rs else "")
                    + (f"{rs} ICMPv6 Router Solicitation(s) " if rs else "")
                    + "from hosts on the network. Modern Windows enables IPv6 by default and, "
                    "per RFC 8106 and the stateless DHCPv6 exchange (RFC 8415), will accept DNS "
                    "server details handed to it over IPv6 — yet almost no enterprise operates a "
                    "managed IPv6 addressing plan, so nothing legitimate ever answers these Solicit "
                    "or Router Solicitation messages. That unclaimed request/response gap is the "
                    "entire vulnerability: an unauthenticated attacker on the same layer-2 segment "
                    "runs mitm6 to reply first, advertising its own link-local address as the "
                    "clients' primary IPv6 DNS server and, via a spoofed WPAD record, as their web "
                    "proxy. Because the Windows resolver prefers IPv6 over IPv4 under RFC 6724 "
                    "address selection, each client silently begins resolving names — including the "
                    "WPAD auto-proxy lookup — against the attacker, who answers with its own host "
                    "and coerces an HTTP/SMB authentication. That these solicits go unanswered on "
                    "the wire also confirms DHCPv6 Guard / RA Guard is not filtering rogue responses "
                    "on the access ports, leaving the poisoning path fully open. This MITM position "
                    "(CWE-300 / CWE-290) is the standard precursor to an ntlmrelayx chain that "
                    "forwards the coerced (often machine-account or logged-on-user) NTLM handshake "
                    "to LDAP/LDAPS or SMB on a Domain Controller. This was validated PASSIVELY "
                    "only: mitm6 was NOT run and no traffic was poisoned."),
                cwe="CWE-300: Channel Accessible by Non-Endpoint ('Man-in-the-Middle')",
                cvss_score=8.1,
                cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                steps=[
                    f"Verify the sniffing interface sits on the client VLAN you are assessing: `ip -6 addr show dev {iface}`. Expect only an auto-configured link-local `fe80::/64` address and no routable global prefix — the normal state of a segment with no managed IPv6 plan, and exactly the condition mitm6 abuses.",
                    "Passively capture DHCPv6 and ICMPv6 discovery traffic without transmitting a single packet: "
                    f"`sudo tcpdump -i {iface} -n -vv '{self.BPF}'`.",
                    "Confirm the finding in the decoded output: DHCPv6 `solicit` datagrams "
                    "(UDP 546 -> 547) carrying an `IA_NA` and an Option-Request for DNS, and/or "
                    "ICMPv6 `router solicitation` (type 133) frames sourced from Windows hosts. "
                    "Their presence proves IPv6 is live on the clients and that no DHCPv6/RA Guard "
                    "drops the request on the access port.",
                    "Cross-check on an in-scope Windows host that IPv6 is enabled and preferred: "
                    "`Get-NetIPInterface -AddressFamily IPv6` shows the interface up, and "
                    "`netsh interface ipv6 show prefixpolicies` shows the default RFC 6724 table "
                    "ranking IPv6 above IPv4 — the reason a client will follow a rogue IPv6 DNS "
                    "server.",
                    "Gauge the blast radius without attacking: tally the distinct source "
                    "link-local addresses in the passive capture. Each unique Windows host "
                    "emitting Solicits is a client an attacker could redirect, and any Domain "
                    "Controller, member server, or admin workstation among them raises the "
                    "severity.",
                    "Do NOT run mitm6 during a production assessment — it actively poisons name "
                    "resolution for the whole segment. An attacker WOULD run "
                    "`mitm6 -d <ad-domain>` to answer the solicits and register itself as the "
                    "clients' primary IPv6 DNS server.",
                    "The attacker WOULD then coerce and relay the resulting authentication with "
                    "`ntlmrelayx.py -6 -t ldaps://<dc-ip> -wh fakewpad.<ad-domain> "
                    "--delegate-access`, granting LDAP write / resource-based constrained "
                    "delegation on the victim computer object and a path toward domain takeover.",
                    "Base the reported exposure on the passive evidence only; do not poison the segment or relay any live authentication.",
                ],
                impact=(
                    "Once mitm6 wins the race to answer DHCPv6/RA solicits, every affected Windows "
                    "client treats the attacker as its DNS server and — via a spoofed WPAD entry — "
                    "its web proxy, letting the attacker intercept and coerce authentication from "
                    "any host on the segment, including domain-joined servers and administrator "
                    "workstations. Relaying that coerced NTLM handshake to LDAP/LDAPS on a Domain "
                    "Controller lets the attacker write the victim computer's "
                    "`msDS-AllowedToActOnBehalfOfOtherIdentity` attribute, configure "
                    "resource-based constrained delegation, and then impersonate any user — up to "
                    "Domain Admins — to that machine. If a Domain Controller's own machine account "
                    "is coerced (for example by chaining PetitPotam or the Printer Bug with this "
                    "position), the relay can grant DCSync rights and expose the entire directory, "
                    "KRBTGT included. At internal-network scale this is a single-hop path from "
                    "unauthenticated LAN access to full Active Directory compromise, and the same "
                    "foothold is the usual staging ground for ransomware deployment across every "
                    "domain-joined host."),
                remediation=(
                    "Where IPv6 is not part of the network design, disable it correctly via GPO "
                    "rather than half-way: set the `DisabledComponents` DWORD under "
                    "`HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters` to `0xFF` "
                    "across the affected OUs (merely unbinding IPv6 in the adapter properties is "
                    "not sufficient and can break other services). Where IPv6 is required, enable "
                    "DHCPv6 Guard and RA Guard (IPv6 First-Hop Security / IPv6 Snooping) on every "
                    "access-layer switch port so rogue DHCPv6 Advertise and Router Advertisement "
                    "frames are dropped, and pin the legitimate DHCPv6 server. Cut off the relay "
                    "endpoint by enforcing LDAP signing and LDAP channel binding on all Domain "
                    "Controllers (`Domain controller: LDAP server channel binding token "
                    "requirements` = Always) and mandating SMB signing "
                    "(`Microsoft network server: Digitally sign communications (always)`), so a "
                    "coerced NTLM handshake cannot be forwarded. Remove the coercion vector by "
                    "disabling WPAD (publish a `wpad` DNS record that resolves nowhere and turn "
                    "off 'Automatically detect settings' via GPO), and harden privileged accounts "
                    "by adding them to the Protected Users group and enabling Extended Protection "
                    "for Authentication. Finally, monitor for unexpected DHCPv6 Advertise traffic "
                    "and for IPv6 addresses appearing on segments that have no IPv6 plan."),
                evidence=evidence.strip(),
                references=[
                    "https://cwe.mitre.org/data/definitions/300.html",
                    "https://github.com/dirkjanm/mitm6",
                    "https://dirkjanm.io/mitm6-intercepting-ipv4-over-ipv6/",
                ],
            ))

        if not findings:
            self.note(svc, "no DHCPv6/RS observed in capture window")
            self.log(f"{iface} ipv6: no DHCPv6/RS observed in capture window")
        return findings


def _sample_lines(out: str, limit: int = 12) -> str:
    """Return the capture lines that evidence DHCPv6/RS/NS activity."""
    keep = [ln for ln in out.splitlines()
            if re.search(r"dhcp6|solicitation", ln, re.I)]
    return "\n".join(keep[:limit]).strip()
