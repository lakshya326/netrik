"""Open proxy checks: HTTP forward proxies (Squid/Polipo/generic, 3128/8080)
and SOCKS proxies (1080).

Both checks are reachability/detection only. The nmap open-proxy NSE scripts
share the `proxy.url` / `proxy.pattern` script-args: with no arguments they run
their *default* test, which relays a request out to www.google.com /
wikipedia.org / computerhistory.org to confirm the proxy forwards. That would
use the client's proxy to reach a third-party/external site, which is out of
scope. We therefore always pin `proxy.url` at the target host itself
(`http://<ip>/`), which forces the scripts' `custom_test` path and keeps every
relayed request inside the engagement scope. A confirmed-open proxy is only
reported when the script prints its success marker on real output; if the probe
cannot be confirmed internally we prefer a (safe) false negative over emitting.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule

# CWE-441 (Unintended Proxy or Intermediary) info-disclosure / pivot band.
_CWE = "CWE-441: Unintended Proxy or Intermediary ('Confused Deputy')"
_CVSS = 5.3
_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"


class SquidModule(BaseModule):
    name = "squid"
    ports = [3128, 8080]
    proto = "tcp"
    service_hints = ["squid", "http-proxy"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; open HTTP proxy check skipped")
            return findings

        # Pin the probe at the in-scope target host so the proxy is only asked to
        # reach the target itself, never an external site (reachability only).
        args = f"proxy.url=http://{svc.ip}/"
        out = self.nmap(svc, scripts="http-open-proxy", script_args=args).out

        # `custom_test` returns "Potentially OPEN proxy." only when a GET/HEAD/
        # CONNECT relayed through the proxy actually succeeded.
        if re.search(r"Potentially OPEN proxy", out, re.I):
            findings.append(self.finding(
                svc,
                title="Open HTTP Forward Proxy",
                description=(
                    "This service is an HTTP forward proxy (typically Squid or a compatible "
                    "daemon on 3128/8080) that honours proxy requests from any unauthenticated "
                    "client able to reach the port — an 'open proxy'. A forward proxy is built to "
                    "take an absolute-URI request (`GET http://host/ HTTP/1.1`) or a "
                    "`CONNECT host:port` tunnel and re-issue it on the client's behalf; when no "
                    "source ACL (`http_access`) or proxy authentication gates that behaviour, the "
                    "relay is exposed to the entire reachable network. The proxy inherits the "
                    "network position and firewall reachability of the host it runs on, so it "
                    "becomes a general-purpose request-forwarding primitive: anything the proxy can "
                    "route to, an anonymous client can now reach through it, and the CONNECT verb "
                    "additionally turns it into a raw TCP tunnel to arbitrary host:port pairs. This "
                    "was confirmed by pinning the relay at the target host itself and observing the "
                    "`Potentially OPEN proxy.` marker; no external site was contacted during the "
                    "test."),
                cwe=_CWE,
                cvss_score=_CVSS,
                cvss_vector=_VECTOR,
                steps=[
                    f"Confirm the service is listening and fingerprint it: `nmap -p {svc.port} -sV {svc.ip}`, which typically reports an HTTP proxy banner (e.g. Squid).",
                    "Run the safe open-proxy check, pinning the relay target to the host itself so "
                    "nothing is ever sent to an external site: "
                    f"`nmap -p {svc.port} --script http-open-proxy "
                    f"--script-args proxy.url=http://{svc.ip}/ {svc.ip}`.",
                    "Observe the script print `Potentially OPEN proxy.` together with the list of "
                    "accepted methods (GET/HEAD/CONNECT), which confirms the relay succeeded with no "
                    "credentials.",
                    "Manually reproduce the forward-proxy relay without leaving scope: "
                    f"`curl -x http://{svc.ip}:{svc.port} http://{svc.ip}/` and confirm the response is "
                    "served back through the proxy rather than refused.",
                    "Gauge blast radius safely by asking the proxy to reach an in-scope internal host it "
                    "should not front for: "
                    f"`curl -sx http://{svc.ip}:{svc.port} http://<internal-host>/` — a served or "
                    "connection-level response (not a 403 from the proxy ACL) shows the relay is "
                    "unrestricted.",
                    "Note the CONNECT pivot risk: the same proxy can be pointed at internal hosts and "
                    "ports the tester should not otherwise reach — e.g. management planes or the cloud "
                    "metadata endpoint — confirming reachability only, without exploiting them.",
                ],
                impact=(
                    "An open forward proxy hands any unauthenticated network client a request-relay "
                    "and TCP-tunnelling primitive that runs with the host's own network reach. An "
                    "attacker uses it for SSRF-style access to internal-only web apps, admin consoles "
                    "and cloud metadata endpoints (e.g. 169.254.169.254, which can yield instance IAM "
                    "credentials), and for pivoting and segmentation bypass — reaching VLANs or DMZ "
                    "segments only the proxy is routed into. Because CONNECT tunnels arbitrary TCP, it "
                    "also enables internal port scanning and service discovery laundered through a "
                    "trusted host, and lets the attacker anonymise outbound abuse so that scanning, "
                    "brute forcing or exfiltration is attributed to the organisation's IP space. In "
                    "practice, a single open proxy on a flat internal network collapses much of the "
                    "segmentation the client relies on for containment."),
                remediation=(
                    "Enforce an explicit allow-list before the proxy will relay: in Squid define `acl` "
                    "objects for the authorised client source ranges, grant them with `http_access allow "
                    "<acl>`, and terminate the ruleset with an explicit `http_access deny all` so the "
                    "default posture is deny. Require proxy authentication (`auth_param` with basic/digest "
                    "or Kerberos/NTLM) for interactive users, and constrain tunnelling with `acl SSL_ports`/"
                    "`acl Safe_ports` plus `http_access deny CONNECT !SSL_ports` so CONNECT is limited to "
                    "approved ports. Bind the listener to an internal management interface instead of "
                    "0.0.0.0 (e.g. `http_port 10.x.x.x:3128`) and firewall the port to trusted networks. If "
                    "this host is not an intentional proxy, decommission the daemon entirely, and monitor "
                    "`access.log` for relayed requests to unexpected destinations."),
                evidence=self.grab(out, "http-open-proxy", span=500) or self.grab(out, "Potentially OPEN proxy", span=300),
                references=[
                    "https://nmap.org/nsedoc/scripts/http-open-proxy.html",
                    "https://cwe.mitre.org/data/definitions/441.html",
                    "http://www.squid-cache.org/Doc/config/http_access/",
                ],
            ))

        if not findings:
            self.log(f"{loc} squid: no issues detected")
        return findings


class SocksModule(BaseModule):
    name = "socks"
    ports = [1080]
    proto = "tcp"
    service_hints = ["socks", "socks5", "socks4"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; open SOCKS proxy check skipped")
            return findings

        # As with the HTTP check, pin the relay target to the host itself so the
        # SOCKS tunnel is only opened back to the in-scope target, never outbound.
        args = f"proxy.url=http://{svc.ip}/"
        out = self.nmap(svc, scripts="socks-open-proxy", script_args=args).out

        # The script only sets `status: open` when a socks4/socks5 CONNECT+GET
        # relayed through the proxy was granted; "pattern not matched"/other
        # states are not treated as open.
        block = self.grab(out, "socks-open-proxy", span=500)
        if block and re.search(r"status:\s*open\b", block, re.I):
            versions = ", ".join(v for v in ("socks4", "socks5") if v in block.lower()) or "socks4/socks5"
            findings.append(self.finding(
                svc,
                title="Open SOCKS Proxy",
                description=(
                    "This service is a SOCKS proxy that accepts connection requests from "
                    "unauthenticated clients and opens TCP tunnels to arbitrary destinations on their "
                    "behalf — an 'open proxy'. SOCKS (RFC 1928 for SOCKS5, RFC 1929 for its optional "
                    "username/password authentication) is a transport-layer relay: the client sends a "
                    "CONNECT command naming a target host and port and, when no authentication method "
                    "is negotiated and no source restriction applies, the proxy blindly establishes the "
                    f"connection and shuttles bytes both ways (detected versions: {versions}). Unlike an "
                    "HTTP proxy it is protocol-agnostic, so it will relay database, RDP, SMB, SSH or any "
                    "other TCP service — not just web traffic — giving an attacker a near-native network "
                    "foothold with the reachability of the proxy host. This was confirmed by pinning the "
                    "tunnel at the target host itself and observing the script's `status: open`; no "
                    "external site was contacted during the test."),
                cwe=_CWE,
                cvss_score=_CVSS,
                cvss_vector=_VECTOR,
                steps=[
                    f"Confirm the service is listening and fingerprint it: `nmap -p {svc.port} -sV {svc.ip}`, which typically identifies a SOCKS4/SOCKS5 listener.",
                    "Run the safe open-proxy check, pinning the tunnel target to the host itself so "
                    "nothing is ever sent to an external site: "
                    f"`nmap -p {svc.port} --script socks-open-proxy "
                    f"--script-args proxy.url=http://{svc.ip}/ {svc.ip}`.",
                    "Observe the script print `status: open` and the negotiated `versions` "
                    "(socks4/socks5); an open status means the CONNECT was granted with no authentication.",
                    "Manually reproduce the tunnel without leaving scope: "
                    f"`curl --socks5 {svc.ip}:{svc.port} http://{svc.ip}/` and confirm the request is "
                    "carried through the proxy rather than rejected during the SOCKS handshake.",
                    "Gauge blast radius safely by tunnelling to an in-scope internal host the proxy should "
                    "not front for: "
                    f"`curl -s --socks5 {svc.ip}:{svc.port} http://<internal-host>/` — a completed "
                    "connection (rather than a SOCKS connection-refused reply) shows the tunnel is "
                    "unrestricted.",
                    "Note the pivot / firewall-bypass reach: because SOCKS relays any TCP service, the same "
                    "tunnel can front for internal RDP, SMB, database or SSH endpoints the tester should not "
                    "otherwise reach — confirm reachability only, do not authenticate or interact further.",
                ],
                impact=(
                    "An open SOCKS proxy gives any unauthenticated network client a protocol-agnostic "
                    "TCP tunnel that runs with the proxy host's network reach, effectively extending the "
                    "internal network out to the attacker. It enables pivoting and segmentation bypass "
                    "into VLANs or DMZ segments only the proxy is routed into, quiet internal port "
                    "scanning and service enumeration laundered through a trusted host, and direct "
                    "reachability to internal-only services — databases, RDP, SMB, management planes — "
                    "that are meant to be unreachable from the attacker's segment. Because the tunnel "
                    "carries arbitrary TCP, an attacker can chain it into credential attacks and lateral "
                    "movement against those services, and can anonymise outbound activity so that "
                    "scanning or exfiltration is attributed to the organisation. On a flat internal "
                    "network, a single open SOCKS proxy is often the difference between a contained "
                    "foothold and free movement across the estate."),
                remediation=(
                    "Bind the SOCKS listener to localhost or a dedicated internal management interface "
                    "rather than 0.0.0.0, and firewall the port so only authorised client hosts can reach "
                    "it. Require authentication — enable SOCKS5 username/password (RFC 1929) or, better, "
                    "GSSAPI, and disable unauthenticated SOCKS4/SOCKS4a entirely — and where the proxy "
                    "supports it, constrain the destinations and ports the tunnel may open with an egress "
                    "ACL so it cannot front for internal-only ranges. If this host is not an intentional "
                    "proxy (open SOCKS is frequently a leftover Dante or `ssh -D` tunnel, or a malware "
                    "relay), identify and decommission the process, and monitor for tunnels opened to "
                    "unexpected internal destinations."),
                evidence=block,
                references=[
                    "https://nmap.org/nsedoc/scripts/socks-open-proxy.html",
                    "https://cwe.mitre.org/data/definitions/441.html",
                    "https://www.rfc-editor.org/rfc/rfc1928",
                ],
            ))

        if not findings:
            self.log(f"{loc} socks: no issues detected")
        return findings
