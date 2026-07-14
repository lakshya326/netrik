"""LLMNR / NBT-NS / mDNS poisoning exposure (network-scope, passive validation).

This module does NOT poison. It only *listens* for the broadcast/multicast
name-resolution requests that make LLMNR/NBT-NS/mDNS poisoning possible:

  * Responder in ANALYZE mode (``-A``) — passive, injects no answers, or
  * tcpdump on UDP 5355 (LLMNR) / 137 (NBT-NS) / 5353 (mDNS) as a fallback.

If clients are observed broadcasting resolvable name queries, an attacker on
the same segment could answer them (Responder *without* ``-A``) to coerce
NetNTLM authentication for offline cracking or SMB/LDAP relay. Validation here
is strictly observe-only; no poisoned responses are ever sent.
"""
from __future__ import annotations

import re
from typing import List, Set

from core.finding import Finding
from modules.base import NetworkModule


class LLMNRModule(NetworkModule):
    name = "llmnr"
    requires_root = True

    # Passive request lines carry one of these "signal" phrases; the Responder
    # startup banner does not, so matching on them avoids banner false positives.
    _QUERY_SIGNALS = ("request by", "request from", "requested by", "analyze mode")

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        iface = self.iface()
        have_responder = self.have("responder")
        have_tcpdump = self.have("tcpdump")

        # Need an interface and at least one passive-capture tool.
        if not iface or not (have_responder or have_tcpdump):
            self.note(svc, "responder/tcpdump/interface unavailable; LLMNR validation skipped")
            return findings

        # Raw-socket capture needs root (directly or via passwordless sudo).
        if not self.is_root and not self.have("sudo"):
            self.note(svc, "raw-socket capture needs root and sudo is unavailable; "
                           "LLMNR validation skipped")
            return findings

        seconds = int(self.cfg("net_capture_seconds", 60))
        out = ""
        tool = ""
        observed: Set[str] = set()

        if have_responder:
            # -A = ANALYZE mode: passively logs queries and sends NO answers.
            cmd = self.sudo(["responder", "-A", "-I", iface, "-d"])
            self.log(f"passively observing name resolution on {iface} for {seconds}s "
                     f"via responder -A (ANALYZE only, no answers sent)")
            r = self.sh(cmd, timeout=seconds)
            out, tool = r.out, "responder"
            observed = self._parse_responder(out)
        elif have_tcpdump:
            cmd = self.sudo(["tcpdump", "-i", iface, "-n", "-c", "200",
                             "udp port 5355 or udp port 137 or udp port 5353"])
            self.log(f"passively capturing LLMNR/NBT-NS/mDNS on {iface} for {seconds}s "
                     f"via tcpdump (observe only)")
            r = self.sh(cmd, timeout=seconds)
            out, tool = r.out, "tcpdump"
            observed = self._parse_tcpdump(out)

        if observed:
            findings.append(self._poisoning_finding(iface, tool, observed, out))
        else:
            self.log(f"{iface} llmnr: no LLMNR/NBT-NS/mDNS broadcasts observed in "
                     f"{seconds}s; no issues detected")
        return findings

    # -- parsing ------------------------------------------------------------ #
    def _parse_responder(self, out: str) -> Set[str]:
        """Return the set of name-resolution protocols seen in Responder -A output."""
        found: Set[str] = set()
        for line in out.splitlines():
            low = line.lower()
            is_query = any(sig in low for sig in self._QUERY_SIGNALS)
            if is_query:
                if "llmnr" in low:
                    found.add("LLMNR")
                if "nbt-ns" in low or "nbt ns" in low or "netbios" in low:
                    found.add("NBT-NS")
                if "mdns" in low:
                    found.add("mDNS")
                if "dhcpv6" in low or "dhcp6" in low:
                    found.add("DHCPv6")
            # BROWSER host/domain announcements are their own signal line.
            if "[browser]" in low and ("host:" in low or "domain:" in low):
                found.add("BROWSER")
        return found

    @staticmethod
    def _parse_tcpdump(out: str) -> Set[str]:
        """Count LLMNR(5355)/NBT-NS(137)/mDNS(5353) packets in tcpdump output."""
        found: Set[str] = set()
        if re.search(r"\.5355(?::|\s|>)", out):
            found.add("LLMNR")
        if re.search(r"\.137(?::|\s|>)", out):
            found.add("NBT-NS")
        if re.search(r"\.5353(?::|\s|>)", out):
            found.add("mDNS")
        return found

    @staticmethod
    def _sample(out: str, needles, limit: int = 12) -> str:
        """Collect up to `limit` observed request lines for the evidence block."""
        lines = []
        for ln in out.splitlines():
            low = ln.lower()
            if any(n in low for n in needles):
                s = ln.strip()
                if s:
                    lines.append(s)
            if len(lines) >= limit:
                break
        return "\n".join(lines)

    # -- finding ------------------------------------------------------------ #
    def _poisoning_finding(self, iface: str, tool: str, observed: Set[str],
                           out: str) -> Finding:
        proto_list = ", ".join(sorted(observed))
        if tool == "responder":
            needles = list(self._QUERY_SIGNALS) + ["[browser]"]
        else:
            needles = ["5355", "5353", ".137"]
        evidence = self._sample(out, needles) or out[:800].strip()

        return self.net_finding(
            title="LLMNR / NBT-NS / mDNS Poisoning Possible (Validated Passively)",
            description=(
                "Windows and many Unix hosts fall back to link-local broadcast/multicast name "
                "resolution — LLMNR (RFC 4795) on UDP 5355, NetBIOS Name Service (NBT-NS, "
                "RFC 1001/1002) on UDP 137, and mDNS (RFC 6762) on UDP 5353 — whenever a "
                "unicast DNS lookup returns NXDOMAIN or times out, which a mistyped hostname, a "
                "WPAD/proxy auto-discovery probe, or a stale mapped drive to a decommissioned "
                "server all trigger routinely. None of these protocols authenticate the "
                "responder: the querying client trusts whichever host on the segment answers "
                "first, so a rogue peer can insert itself as a man-in-the-middle (CWE-300) and "
                "impersonate the requested name (spoofing, CWE-290) with a forged answer. "
                "Passive observation via "
                + ("Responder ANALYZE mode" if tool == "responder" else "tcpdump")
                + f" confirmed live name-resolution requests on interface {iface} "
                f"(observed: {proto_list}), proving clients on this segment are actively "
                "broadcasting resolvable queries that an attacker is positioned to answer. By "
                "replying with its own IP, an attacker coerces the client into authenticating "
                "over SMB or HTTP and captures the resulting NetNTLMv1/v2 challenge-response, "
                "which can be cracked offline or relayed live to SMB/LDAP/AD CS. IMPORTANT: "
                "this validation only LISTENED — Responder was run with the -A (analyze) flag / "
                "tcpdump was used passively, so NO poisoned responses were sent and no client "
                "was actually intercepted during testing."),
            cwe="CWE-300: Channel Accessible by Non-Endpoint (Man-in-the-Middle)",
            cvss_score=8.1,
            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
            steps=[
                "Identify the layer-2 capture interface facing the client VLAN: run "
                f"`ip -br addr` and select the adapter on the target segment (here `{iface}`).",
                "Start a strictly PASSIVE listener — the `-A` flag puts Responder in ANALYZE "
                "mode, which records every query it sees but injects NO answers: "
                f"`sudo responder -A -I {iface} -d`. (Tool-free fallback, also passive: "
                f"`sudo tcpdump -i {iface} -n "
                "'udp port 5355 or udp port 137 or udp port 5353'`.)",
                "Observe request lines such as `[Analyze mode: LLMNR] Request by <ip> for "
                "<name>, ignoring` and the equivalent NBT-NS / MDNS / BROWSER entries — each "
                "one is a client on the wire broadcasting a resolvable name query that an "
                f"attacker could answer. Protocols observed during this test: {proto_list}.",
                "Verify at the packet level that these are genuine group queries, not stray "
                "unicast traffic: `sudo tcpdump -i " + iface + " -n -vv "
                "'udp port 5355 or udp port 137 or udp port 5353'` and confirm the destinations "
                "are the well-known groups (LLMNR `224.0.0.252`, mDNS `224.0.0.251`, NBT-NS the "
                "subnet broadcast) on the standard ports.",
                "Gauge the blast radius safely by tallying the distinct source IPs and the "
                "requested names in the analyze log (`grep -Eo 'Request by [0-9.]+ for [^,]+' "
                "Responder-Session.log | sort -u`) — this shows how many hosts are coercible and "
                "whether high-value names like `WPAD` or a retired file server are being asked "
                "for, all without ever sending an answer.",
                "Note that validation was strictly passive: no answers or poisoned responses "
                "were sent, so no client was MITM'd or had credentials captured during the test.",
                "Confirm the exposure (DESCRIBED, NOT PERFORMED): an attacker running Responder "
                "WITHOUT `-A` would instead answer these same requests, making the client submit "
                "NetNTLM authentication. Those hashes can be cracked offline with `hashcat` or "
                "relayed with a tool such as `ntlmrelayx.py` to any SMB/LDAP/AD CS host that "
                "does not enforce signing or channel binding.",
            ],
            impact=(
                "An unauthenticated attacker with only a foothold on this layer-2 segment — a "
                "rogue laptop on an open switchport, a compromised workstation, or a wireless "
                "bridge — can run Responder to answer these broadcasts and coerce Windows "
                "clients into authenticating to it, harvesting NetNTLMv1/v2 challenge-response "
                "hashes without ever touching a domain controller. NetNTLMv1 can be downgraded "
                "and effectively converted to the account's NTLM hash within hours, and weak or "
                "reused NetNTLMv2 passwords fall to `hashcat` wordlists — either way the "
                "attacker recovers usable domain credentials. Alternatively the coerced "
                "authentication is relayed in real time to any SMB, LDAP, or AD CS endpoint "
                "that does not enforce signing or channel binding, allowing the attacker to "
                "dump local SAM hashes, request an enrollment certificate impersonating the "
                "victim, or make an AD object/DACL change. Because a single coerced privileged "
                "or service account is routinely reused across the estate, this commonly "
                "escalates from an anonymous network position to broad lateral movement and, in "
                "poorly hardened Active Directory, full domain compromise."),
            remediation=(
                "Disable LLMNR fleet-wide via Group Policy (Computer Configuration > "
                "Administrative Templates > Network > DNS Client > 'Turn off multicast name "
                "resolution' = Enabled, i.e. registry EnableMulticast=0 under "
                "HKLM\\...\\Windows NT\\DNSClient). Disable NetBIOS over TCP/IP (NBT-NS) on every "
                "adapter — push the DHCP scope option or set NetbiosOptions=2 / the adapter WINS "
                "tab to 'Disable NetBIOS over TCP/IP' — and turn off mDNS/Bonjour on hosts where "
                "it is not required. As defense-in-depth against relay, require SMB signing (GPO "
                "'Microsoft network server: Digitally sign communications (always)'), enforce "
                "LDAP signing and LDAP channel binding on domain controllers, and enable "
                "Extended Protection for Authentication (disabling HTTP enrollment) on AD CS web "
                "endpoints. Finally, fix the root cause by ensuring internal DNS and WPAD/proxy "
                "configuration resolve every expected name so clients never fall back to "
                "broadcast, and deploy a poisoning canary or IDS signature that alerts on rogue "
                "LLMNR/NBT-NS answers to detect exploitation attempts."),
            evidence=evidence,
            references=[
                "https://cwe.mitre.org/data/definitions/300.html",
                "https://www.thehacker.recipes/a-d/movement/mitm-and-coerced-authentications/llmnr-nbtns-mdns-spoofing",
                "https://attack.mitre.org/techniques/T1557/001/",
            ],
        )
