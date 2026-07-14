"""NTP (123 / udp) service checks."""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule


class NTPModule(BaseModule):
    name = "ntp"
    ports = [123]
    proto = "udp"
    service_hints = ["ntp"]

    NSE = "ntp-info,ntp-monlist"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; NTP checks skipped")
            return findings

        r = self.nmap(svc, scripts=self.NSE)
        out = r.out
        loc = f"{svc.ip}:{svc.port}"

        # 1) monlist enabled -> amplification/reflection + client IP disclosure --
        # Require the ntp-monlist header AND real association data so an empty /
        # refused response (monlist disabled) does not trigger a false positive.
        monlist = bool(re.search(r"ntp-monlist", out, re.I)) and bool(re.search(
            r"(Public|Private)\s+(Servers|Clients|Peers)|Target is synchronised|"
            r"Alternative (Target Interfaces|Monlist)", out, re.I))
        if monlist:
            findings.append(self.finding(
                svc,
                title="NTP monlist Amplification / Information Disclosure",
                description=(
                    "This NTP daemon still answers the legacy Mode 7 `monlist` control request "
                    "(ntpd's private ntpdc query protocol), which returns the last up to ~600 "
                    "hosts that recently exchanged time with the server, packed roughly six "
                    "associations per response packet. The weakness is twofold. First, it is a "
                    "textbook amplification vector: a small spoofed-source request elicits a "
                    "burst of large UDP response packets aimed at the forged address, yielding "
                    "a bandwidth amplification factor as high as ~200x — the exact primitive "
                    "behind the 2013-2014 NTP reflection DDoS wave (CVE-2013-5211). Second, the "
                    "response is an unauthenticated disclosure: it enumerates the IP addresses "
                    "of recent NTP peers and clients, effectively handing an attacker a map of "
                    "internal hosts and their time-source relationships without probing any of "
                    "them. Any host that can reach UDP/123 may issue the query anonymously, and "
                    "on a flat internal network that inventory accelerates target selection and "
                    "lateral-movement planning. The behaviour exists because pre-4.2.7 ntpd "
                    "ships the monitor facility enabled by default with no query restriction."),
                cwe="CWE-406: Insufficient Control of Network Message Volume (Network Amplification)",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
                steps=[
                    f"Confirm the service is reachable and fingerprint the daemon: "
                    f"`nmap -sU -p {svc.port} -sV {svc.ip}`; a UDP/123 `ntp` service with a "
                    f"version banner confirms an active target.",
                    f"Run the safe detection script: "
                    f"`nmap -sU -p {svc.port} --script ntp-monlist {svc.ip}`.",
                    "Observe the script return populated association lists (e.g. `Public "
                    "Clients`, `Private Clients`, `Public Servers`) rather than an empty or "
                    "closed-connection result; a populated list confirms the Mode 7 monlist "
                    "request is honoured and the monitor facility is enabled.",
                    "Corroborate with the legacy read-only client (no flooding): "
                    f"`ntpdc -n -c monlist {svc.ip}` returns the same recent-peer table, "
                    f"proving the disclosure is reproducible outside nmap.",
                    "Enumerate the client IPs from that output and cross-reference them against "
                    "the internal host inventory; each address is a live system that trusts "
                    "this server for time, illustrating the reconnaissance value of the leak.",
                    "To gauge amplification safely, capture one exchange with "
                    "`tcpdump -ni any udp port 123` in a second terminal while issuing a single "
                    "monlist query, then compare the tiny request against the multi-packet "
                    "response; the response-to-request byte ratio demonstrates the reflection "
                    "potential. Do NOT send high-volume, repeated, or spoofed-source requests.",
                ],
                impact=(
                    "An attacker can spoof the source IP on monlist requests to turn this host "
                    "into a high-ratio reflector, drowning a victim of their choosing in "
                    "amplified UDP traffic while the abuse appears to originate from your "
                    "address space — implicating the organisation in a DDoS and consuming its "
                    "uplink. Independently, the monlist response hands any unauthenticated party "
                    "a rolling inventory of internal NTP clients and peers: workstation, server, "
                    "and appliance IP addresses plus the upstream time sources they trust. That "
                    "inventory shortcuts network mapping for an intruder who already has a "
                    "foothold, spotlighting live hosts and the central time infrastructure worth "
                    "targeting. Combined, the finding creates both an outbound liability "
                    "(participation in third-party attacks) and an inbound reconnaissance leak "
                    "that accelerates lateral movement."),
                remediation=(
                    "Disable the monitor facility that backs monlist: add `disable monitor` to "
                    "`ntp.conf` and upgrade to ntpd 4.2.7p26 or later, where the vulnerable "
                    "ntpdc monlist request is removed by default. Lock down control queries "
                    "with a default-deny rule — `restrict default kod limited nomodify notrap "
                    "nopeer noquery` plus explicit `restrict` allowances only for trusted "
                    "management subnets — or migrate to chrony, which does not implement the "
                    "legacy Mode 7 protocol at all. As defence in depth, block or rate-limit "
                    "inbound UDP/123 at the perimeter, permit NTP only from designated upstream "
                    "servers, and deploy BCP38/RFC 2827 anti-spoofing egress filtering so "
                    "forged-source packets cannot leave the network. Finally, monitor UDP/123 "
                    "for anomalous request volumes and large asymmetric responses to detect "
                    "reflection abuse early."),
                evidence=self.grab(out, "ntp-monlist"),
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2013-5211",
                    "https://nmap.org/nsedoc/scripts/ntp-monlist.html",
                    "https://www.cisa.gov/news-events/alerts/2014/01/13/ntp-amplification-attacks-using-cve-2013-5211",
                ],
            ))

        # 2) version / Mode 6 read-variables (system) disclosure -----------------
        if re.search(r"ntp-info", out, re.I) and re.search(
                r"(receive time stamp|version:|processor:|system:|stratum:|refid:|precision:)",
                out, re.I):
            findings.append(self.finding(
                svc,
                title="NTP System Variable / Version Disclosure (Mode 6/7)",
                description=(
                    "The daemon answers unauthenticated NTP control-mode queries — Mode 6 "
                    "`read variables` (`readvar`) and the related Mode 7 private requests — from "
                    "any client, returning its internal system variables in cleartext. Those "
                    "variables typically include the exact ntpd build string and version, the "
                    "host processor architecture and operating-system name, the current stratum "
                    "and precision, root delay/dispersion, and the reference identifier of the "
                    "upstream time source. Ordinary NTP clients need none of this — they require "
                    "only the timestamp exchange in Mode 3/4 — so exposing it is a pure "
                    "information leak, driven by ntpd's default of answering control queries "
                    "without a `restrict ... noquery` rule. The disclosed version string lets an "
                    "attacker map the host to known ntpd CVEs and select version-specific "
                    "exploits, while the OS and reference-ID data enrich a broader fingerprint "
                    "of the environment and its trust relationships. The same control-mode "
                    "surface that leaks these variables is also the channel abused for Mode 6/7 "
                    "reflection, so leaving it open carries an amplification liability too."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=3.7,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Run the detection script: "
                    f"`nmap -sU -p {svc.port} --script ntp-info {svc.ip}`.",
                    "Observe the returned system variables (e.g. `version:`, `processor:`, "
                    "`system:`, `stratum:`, `refid:`), which confirms the daemon answers "
                    "unauthenticated Mode 6/7 read-variables requests.",
                    "Corroborate with the native read-only query tool: "
                    f"`ntpq -c rv {svc.ip}` returns the same variable set, proving the leak is "
                    f"reproducible with standard NTP tooling and not an nmap artefact.",
                    "Record the exact `version:` build string and the `system:`/`processor:` "
                    "values; these pin the daemon to a specific ntpd release and host OS.",
                    "Gauge blast radius by cross-referencing the disclosed ntpd version against "
                    "public advisories (e.g. `searchsploit ntp` or the NVD); a build predating "
                    "the current 4.2.8p-series is exposed to documented remote crash and "
                    "information-disclosure CVEs.",
                    "Confirm no authentication is required by repeating `ntpq -c rv` from an "
                    "untrusted subnet with no credentials, establishing that any host able to "
                    "reach UDP/123 can harvest this data anonymously.",
                ],
                impact=(
                    "An unauthenticated attacker learns the precise ntpd version and host "
                    "operating system, collapsing the guesswork in exploit selection; if the "
                    "disclosed build matches a known ntpd vulnerability — several allow remote "
                    "crashes or memory disclosure — the finding becomes a direct stepping stone "
                    "toward compromise. The reference identifier and stratum reveal which "
                    "upstream server this host trusts for time, information useful for "
                    "time-shifting attacks against certificate validation, Kerberos ticket "
                    "lifetimes, or log-correlation integrity. Aggregated across the estate, "
                    "these responses give an intruder a low-noise inventory of OS versions and "
                    "time topology without triggering authentication or IDS-worthy exploitation "
                    "traffic. The exposed control channel additionally lets the host be "
                    "conscripted into Mode 6/7 reflection DDoS."),
                remediation=(
                    "Add a default-deny control restriction to `ntp.conf` — "
                    "`restrict default noquery nomodify notrap nopeer` (and the IPv6 equivalent "
                    "`restrict -6 default noquery nomodify notrap nopeer`) — then grant "
                    "query-capable access only to explicit trusted management hosts that "
                    "genuinely need `ntpq`/`ntpdc`. Keep ntpd patched to the current 4.2.8p "
                    "series, or migrate to chrony and bind its command socket to localhost so "
                    "control queries are never network-exposed. At the network edge, filter "
                    "inbound UDP/123 so only designated upstream time sources and monitoring "
                    "hosts can reach the daemon, and rate-limit the port to blunt residual "
                    "reflection use. Verify the fix by re-running `ntpq -c rv <host>` from an "
                    "untrusted subnet and confirming the request is refused."),
                evidence=self.grab(out, "ntp-info"),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://nmap.org/nsedoc/scripts/ntp-info.html",
                    "https://support.ntp.org/Support/AccessRestrictions",
                ],
            ))

        if not findings:
            self.log(f"{loc} ntp: no issues detected")
        return findings
