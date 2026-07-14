"""VNC (5900-5903) service checks."""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule


class VNCModule(BaseModule):
    name = "vnc"
    ports = [5900, 5901, 5902, 5903]
    proto = "tcp"
    service_hints = ["vnc"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; VNC checks skipped")
            return findings

        out = self.nmap(svc, scripts="vnc-info,vnc-title,realvnc-auth-bypass").out

        # 1) No authentication (security type "None") -----------------------
        if re.search(r"Security types:.*None", out, re.I) or re.search(r"\bNone \(1\)", out):
            findings.append(self.finding(
                svc,
                title="VNC Server Requires No Authentication",
                description=("This endpoint speaks the RFB (Remote Framebuffer) protocol (RFC 6143) "
                             "and advertises security type 1, 'None', during the post-ProtocolVersion "
                             "security handshake, meaning it hands a client the full framebuffer and "
                             "input channel with no authentication exchange whatsoever. A properly "
                             "configured VNC server would offer type 2 (VNC Authentication, a DES "
                             "challenge-response) or a stronger vendor/TLS scheme; here the client "
                             "simply selects 'None', the server returns SecurityResult OK, and the "
                             "ClientInit/ServerInit exchange begins streaming live screen updates plus "
                             "keyboard and pointer injection. Because RFB carries the entire "
                             "interactive session, every pixel the console user sees and every "
                             "keystroke, whoever reaches this port controls the desktop exactly as if "
                             "seated at the machine. VNC listeners are routinely stood up this way for "
                             "'quick' remote support, kiosk displays, lab or headless appliances, and "
                             "the operator forgets the box is reachable across a flat internal network. "
                             "No credential, exploit, or user interaction is required: plain TCP reach "
                             "to the listening port is enough."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Run `nmap -p {svc.port} --script vnc-info {svc.ip}` and confirm the reported "
                    "security types include `None (1)`, which shows the server accepts the null "
                    "security type.",
                    "Note whether any authenticated type such as `VNC Authentication (2)` is also "
                    "offered; when only `None` is advertised there is no password path at all.",
                    f"Complete the RFB handshake read-only, e.g. `vncviewer -ViewOnly {svc.ip}:{svc.port}` "
                    "or a snapshot client, and observe the desktop framebuffer renders immediately "
                    "with no password prompt.",
                    "Confirm from the client trace that the server returned SecurityResult OK after "
                    "the client selected security type 1, proving authentication was skipped.",
                    "Record the logged-in user shown on the exposed desktop to gauge blast radius; an "
                    "administrator or domain-user session magnifies the exposure.",
                    f"Enumerate how widely this is reachable with `nmap -p {svc.port} --open "
                    "<internal-CIDR>` to identify other hosts exposing the same unauthenticated VNC, "
                    "without interacting with them.",
                ],
                impact="An attacker anywhere on the internal network gains complete, unauthenticated "
                       "interactive control of this host's console session at the privilege of "
                       "whoever is logged in. From that desktop they can read on-screen data, open a "
                       "terminal or browser, harvest cached credentials and live browser sessions, "
                       "and drop tooling, turning one exposed port into a network foothold. If the "
                       "interactive user is a local administrator or domain account, the attacker can "
                       "reuse those tokens to mount shares and move laterally toward domain "
                       "compromise. VNC consoles commonly sit on jump hosts, server desktops, and "
                       "SCADA/HMI operator stations, so control of this one screen can cascade into "
                       "control of the systems it manages, and because the access leaves little "
                       "authentication trail the intrusion can persist unnoticed.",
                remediation="Disable the RFB 'None' security type and require authentication: on "
                            "TigerVNC/RealVNC set `SecurityTypes=VncAuth` with a strong password or, "
                            "preferably, `SecurityTypes=TLSVnc`/`X509Vnc`; on macOS enable Screen "
                            "Sharing with a required password. Choose a VNC implementation that "
                            "supports TLS or Kerberos so the framebuffer and credentials are encrypted "
                            "in transit, since legacy VNC auth relies on weak DES. Bind the listener "
                            "to localhost and have operators reach it only over an SSH tunnel "
                            "(`ssh -L 5900:localhost:5900`) or VPN, and firewall the VNC port to a "
                            "dedicated management VLAN. Finally, inventory every VNC endpoint, disable "
                            "the service where remote console is not needed, and alert on new RFB "
                            "sessions or connections originating outside the management range.",
                evidence=self.grab(out, "vnc-info") or out[:500],
                references=["https://cwe.mitre.org/data/definitions/306.html",
                            "https://datatracker.ietf.org/doc/html/rfc6143"],
            ))

        # 2) RealVNC auth bypass CVE-2006-2369 ------------------------------
        if re.search(r"realvnc-auth-bypass.*VULNERABLE", out, re.I | re.S):
            findings.append(self.finding(
                svc,
                title="RealVNC Authentication Bypass (CVE-2006-2369)",
                description=("This RealVNC server is vulnerable to CVE-2006-2369, a flaw in the RFB "
                             "security-type negotiation of RealVNC 4.1.1. During the handshake the "
                             "server advertises the list of security types it supports (for example "
                             "type 2, VNC Authentication) and the client replies with the one it "
                             "wishes to use; the defect is that the server accepts whatever type the "
                             "client returns without verifying it was actually in the offered list. A "
                             "trivially modified or scripted client therefore answers with type 1, "
                             "'None', the server skips the DES challenge-response entirely, returns "
                             "SecurityResult OK, and hands over the framebuffer, so the configured VNC "
                             "password provides no protection at all. Unlike a weak-password issue no "
                             "guessing is involved and the strength of the set password is irrelevant, "
                             "which makes exploitation instant and reliable. Any attacker able to "
                             "reach this RFB port obtains full interactive desktop control, which is "
                             "why this bug remains a favourite for opportunistic internal compromise "
                             "of legacy remote-support installs."),
                cwe="CWE-287: Improper Authentication",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[f"Run `nmap -p {svc.port} --script realvnc-auth-bypass {svc.ip}` to probe the "
                       "security-type negotiation.",
                       "Observe the script reports the state as `VULNERABLE`, meaning the server "
                       "accepted a client-forced `None` type despite advertising VNC Authentication.",
                       f"Fingerprint the build with `nmap -p {svc.port} -sV {svc.ip}` and confirm it "
                       "is RealVNC 4.1.x (the affected 4.1.1 lineage).",
                       "Cross-check the advertised security types: a server that offers type 2 "
                       "(`VNC Authentication`) yet accepts type 1 (`None`) is exactly the condition "
                       "CVE-2006-2369 describes.",
                       f"For manual confirmation, drive a client that forces RFB security type 1 "
                       f"against {svc.ip}:{svc.port} in view-only mode and observe the server returns "
                       "SecurityResult OK and streams the framebuffer without ever issuing the DES "
                       "challenge.",
                       "Note the logged-in user on the exposed desktop to gauge the privilege level "
                       "an attacker would inherit."],
                impact="Exploitation gives an attacker full unauthenticated remote control of this "
                       "host's desktop despite a configured VNC password, so every password-based "
                       "control on this box is effectively moot at the console. With interactive "
                       "access at the logged-in user's privilege level an adversary can read and "
                       "exfiltrate on-screen and stored data, capture or reset credentials, launch a "
                       "shell, and install persistence. Because RealVNC 4.1.1 installs typically live "
                       "on long-lived legacy support and jump hosts, the compromised desktop is "
                       "frequently a springboard for lateral movement into the wider internal estate "
                       "and, if the account is privileged, toward domain compromise. The attack is "
                       "scriptable and leaves minimal authentication logging, making it ideal for "
                       "stealthy, repeatable access.",
                remediation="Upgrade RealVNC immediately to a patched release (4.1.2 or later, ideally "
                            "a current supported build), since no configuration change fixes the "
                            "negotiation flaw in 4.1.1. After patching, enforce a strong VNC password "
                            "or, better, TLS/X509-based security types so credentials and the session "
                            "are encrypted rather than relying on legacy DES auth. Restrict the VNC "
                            "port to a dedicated management VLAN and require operators to reach it "
                            "only over an SSH tunnel or VPN instead of exposing it on the flat "
                            "network. Inventory all RealVNC instances by version, decommission "
                            "unsupported 4.1.x deployments, and monitor for VNC sessions that "
                            "negotiate the `None` security type as a bypass indicator.",
                evidence=self.grab(out, "realvnc-auth-bypass"),
                references=["https://nvd.nist.gov/vuln/detail/CVE-2006-2369",
                            "https://www.rapid7.com/db/modules/auxiliary/admin/vnc/realvnc_41_bypass/"],
            ))

        # 3) Weak VNC password (opt-in) -------------------------------------
        if self.creds_enabled and self.have("hydra"):
            wl = self.cfg("creds_file_vnc")
            if wl:
                r = self.sh(["hydra", "-P", wl, "-t", "4", "-w", "6", "-f", "-o", "-",
                             f"vnc://{svc.ip}:{svc.port}"], timeout=600)
                m = re.search(r"password:\s*(\S+)", r.out)
                if m:
                    findings.append(self.finding(
                        svc,
                        title="VNC Weak / Guessable Password",
                        description=(f"An online password-guessing attack against this VNC service "
                                     f"succeeded, recovering the password `{m.group(1)}` from a "
                                     "wordlist. VNC's classic authentication (RFB security type 2) is "
                                     "a single DES challenge-response over an 8-byte password with no "
                                     "username, no account lockout, and no rate limiting, so the "
                                     "entire security of the interactive desktop rests on that one "
                                     "shared secret. Because VNC truncates the password to 8 "
                                     "characters and many deployments reuse a short, memorable, or "
                                     "vendor-default value, the effective keyspace is small enough to "
                                     "fall to a modest wordlist in seconds. The absence of lockout "
                                     "means an attacker can grind guesses continuously without "
                                     "tripping any control. Once the password is known the attacker "
                                     "gains the same full desktop control as the legitimate operator, "
                                     "and any reuse of this secret on other VNC hosts or systems "
                                     "extends the compromise."),
                        cwe="CWE-521: Weak Password Requirements",
                        cvss_score=9.8,
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        steps=[f"Confirm the service requires VNC Authentication with `nmap -p "
                               f"{svc.port} --script vnc-info {svc.ip}`, noting security type 2 "
                               "(`VNC Authentication`) is advertised.",
                               f"Run a throttled online guessing attack with `hydra -P {wl} -t 4 -w 6 "
                               f"-f vnc://{svc.ip}:{svc.port}` against the credential wordlist.",
                               "Observe hydra reports a valid `password:` line, confirming a wordlist "
                               "entry was accepted by the RFB DES challenge-response.",
                               f"Independently verify by completing the handshake in view-only mode "
                               f"with `vncviewer -ViewOnly {svc.ip}:{svc.port}` and the recovered "
                               "password, then observe the desktop renders, proving the secret is "
                               "live.",
                               "Note that the server accepted repeated authentication attempts "
                               "without lockout or throttling, confirming the absence of "
                               "anti-automation controls.",
                               "Record the logged-in user shown on the desktop to gauge the privilege "
                               "level and blast radius the credential grants."],
                        impact="With a valid VNC password an attacker obtains full interactive "
                               "control of this host's desktop at the logged-in user's privilege "
                               "level, reading on-screen data, running programs, and injecting "
                               "keystrokes as if physically present. VNC passwords are commonly "
                               "shared across a fleet of hosts and set to weak or default values, so "
                               "this single recovered secret likely unlocks additional VNC endpoints "
                               "and may match credentials reused elsewhere. From the desktop the "
                               "attacker can harvest stored credentials and sessions, pivot to "
                               "internal systems, and establish persistence; if the console user is "
                               "an administrator or domain account this accelerates toward broader "
                               "network and domain compromise. Because VNC auth carries no username "
                               "and no lockout, the same weakness enables unlimited future guessing "
                               "against related hosts.",
                        remediation="Replace the weak secret with a long, unique, randomly generated "
                                    "password and prohibit reuse across hosts. Where the "
                                    "implementation supports it, migrate off legacy VNC authentication "
                                    "(8-character DES) to TLS/X509-based security types (for example "
                                    "TigerVNC `SecurityTypes=TLSVnc`) so credentials are encrypted and "
                                    "not length-truncated, and integrate with centralized "
                                    "authentication where possible. Restrict the VNC port to a "
                                    "management VLAN and require access over an SSH tunnel or VPN so "
                                    "the service is never directly reachable for online guessing. Add "
                                    "anti-automation and monitoring, alerting on repeated failed RFB "
                                    "authentications and on connections from outside the management "
                                    "range, and rotate any password that may have been exposed; "
                                    "prefer a modern remote-access solution with MFA and lockout for "
                                    "interactive console access.",
                        evidence=m.group(0),
                        references=["https://cwe.mitre.org/data/definitions/521.html",
                                    "https://datatracker.ietf.org/doc/html/rfc6143#section-7.2.2"],
                    ))

        if not findings:
            self.log(f"{svc.ip}:{svc.port} VNC: no issues detected")
        return findings
