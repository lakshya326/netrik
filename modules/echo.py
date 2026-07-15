"""Echo Protocol (echo, 7/tcp,udp) exposure — detection only."""
from __future__ import annotations

from typing import List

from core.finding import Finding
from modules.base import BaseModule


class EchoModule(BaseModule):
    name = "echo"
    ports = [7]
    proto = "tcp"
    service_hints = ["echo"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []

        if not self.have("nmap"):
            self.note(svc, "nmap not installed; echo checks skipped")
            return findings

        r = self.nmap(svc, scripts="banner")
        out = r.out

        if not out.strip():
            self.log(f"{svc.ip}:{svc.port} echo: no service response")
            return findings

        findings.append(self.finding(
            svc,
            title="Echo Service Enabled (Amplification / Reflection Surface)",
            description=(
                "The legacy Echo protocol service (RFC 862) is reachable and "
                "responds to unauthenticated requests by mirroring back any data "
                "sent to it. This service predates modern security practice, has "
                "no legitimate production use today, and when reachable — "
                "particularly over UDP — can be abused as a reflection/"
                "amplification primitive or paired with other legacy small "
                "services (e.g. chargen) to create a traffic loop between two "
                "hosts."),
            cwe="CWE-406: Insufficient Control of Network Message Volume",
            cvss_score=5.3,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
            steps=[
                f"Confirm the port is open and fingerprint it: "
                f"`nmap -p {svc.port} -sV {svc.ip}`.",
                f"Read the banner/response safely (no flooding): "
                f"`nmap -p {svc.port} --script banner {svc.ip}`.",
                "Observe that the service echoes data back, confirming it "
                "answers unauthenticated requests.",
            ],
            impact=(
                "A reachable echo service unnecessarily widens the host's "
                "exposed attack surface and can be leveraged as a reflector in "
                "network abuse, especially if UDP echo is exposed to untrusted "
                "networks."),
            remediation=(
                "Disable the echo service (and other legacy inetd 'small "
                "services') on the host. If it must remain for legacy reasons, "
                "restrict access at the network edge to trusted hosts only."),
            evidence=self.grab(out, "echo"),
            references=[
                "https://datatracker.ietf.org/doc/html/rfc862",
                "https://nmap.org/nsedoc/scripts/banner.html",
            ],
        ))
        return findings
