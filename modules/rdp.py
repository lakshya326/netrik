"""RDP (3389) service checks."""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule

NSE = "rdp-ntlm-info,rdp-enum-encryption,rdp-vuln-ms12-020,ssl-cert"


class RDPModule(BaseModule):
    name = "rdp"
    ports = [3389]
    proto = "tcp"
    service_hints = ["ms-wbt-server", "rdp"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; RDP checks skipped")
            return findings

        r = self.nmap(svc, scripts=NSE, timeout=300)
        out = r.out

        # 1) NLA not enforced ------------------------------------------------
        nla_off = (re.search(r"CredSSP.*not|NLA.*(disabled|not required)", out, re.I) or
                   ("rdp-enum-encryption" in out and "SSL_NLA" not in out and "CredSSP" not in out))
        if nla_off:
            findings.append(self.finding(
                svc,
                title="RDP Network Level Authentication (NLA) Not Enforced",
                description=("Network Level Authentication uses the CredSSP security provider to "
                             "authenticate the user at the transport layer, over TLS, BEFORE the "
                             "server creates a session or starts the graphical Winlogon desktop. "
                             "This endpoint negotiates a weaker security layer (Standard RDP "
                             "Security or bare TLS) that does not require CredSSP, so any anonymous "
                             "attacker who can reach TCP 3389 completes the RDP connection sequence "
                             "and is handed an interactive logon screen without presenting a single "
                             "credential. Because the session and its pre-authentication protocol "
                             "handlers (MCS channel setup, virtual channel binding) are reachable "
                             "unauthenticated, the full pre-auth attack surface is exposed — this is "
                             "precisely the code path that BlueKeep (CVE-2019-0708) and MS12-020 "
                             "(CVE-2012-0002) abuse. The absence of CredSSP mutual authentication "
                             "also means a rogue or man-in-the-middle RDP server can present a "
                             "convincing logon prompt and harvest the credentials the victim types, "
                             "with no client-side warning that server identity was never proven."),
                cwe="CWE-287: Improper Authentication",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L",
                steps=[
                    f"Run `nmap -p {svc.port} --script rdp-enum-encryption {svc.ip}` to enumerate the security layers the server will negotiate.",
                    "Observe that the output lists `Native RDP` and/or `SSL` as accepted but does NOT mark `CredSSP (NLA)` as required, confirming a session can be established without transport-layer authentication.",
                    f"Corroborate with `rdp-sec-check.pl {svc.ip}` if available and note that `Protocol NLA` / `PROTOCOL_HYBRID` is reported as supported-but-not-mandatory.",
                    f"Manually verify by connecting with a client forced to the legacy layer, e.g. `xfreerdp /v:{svc.ip} /sec:rdp +auth-only` or `xfreerdp /v:{svc.ip}` — confirm you are presented the remote Winlogon prompt before supplying any credential (do not attempt to log in).",
                    f"Gauge blast radius by checking exposure with `nmap -p {svc.port} --open <subnet>` to count how many hosts in the same segment accept RDP without NLA and would share this pre-auth surface.",
                ],
                impact="An unauthenticated attacker on the internal network can reach the pre-authentication RDP code paths, making the host a direct target for wormable pre-auth exploits such as BlueKeep and MS12-020 that yield SYSTEM-level code execution or a kernel crash. Even absent a memory-corruption bug, the missing CredSSP mutual authentication lets an attacker stand up a rogue RDP listener (or MITM an existing session via ARP/LLMNR spoofing) to capture the credentials of administrators who connect, and RDP credentials are frequently domain or local-admin accounts that unlock lateral movement across the estate. The exposed session allocation also permits resource-exhaustion of the host by anonymous clients.",
                remediation="Require NLA everywhere: set the GPO `Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Security > Require user authentication for remote connections by using Network Level Authentication` to Enabled (equivalently registry `HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp\\UserAuthentication = 1`). Force the TLS security layer with `SecurityLayer = 2` and `MinEncryptionLevel = 3` (High), and disable the legacy `PROTOCOL_RDP` fallback. Back this with a valid enterprise-CA certificate (see the certificate finding), restrict TCP 3389 to jump hosts/VPN via host and network firewall rules, and monitor Windows Security event IDs 4624/4625 on RDP-Tcp for anomalous pre-auth connection attempts.",
                evidence=self.grab(out, "rdp-enum-encryption"),
                references=["https://cwe.mitre.org/data/definitions/287.html",
                            "https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/network-level-authentication"],
            ))

        # 2) MS12-020 --------------------------------------------------------
        if re.search(r"rdp-vuln-ms12-020.*VULNERABLE", out, re.I | re.S):
            findings.append(self.finding(
                svc,
                title="RDP MS12-020 Denial of Service / RCE (CVE-2012-0002)",
                description=("MS12-020 (CVE-2012-0002) is a use-after-free in the RDP kernel driver "
                             "(termdd.sys) triggered during MCS connection setup, before any "
                             "authentication occurs. When a client sends a maliciously ordered "
                             "T.125 MCS Connect Initial / channel-join sequence, the driver frees "
                             "an object and then dereferences the dangling pointer, corrupting "
                             "kernel memory. Because the flaw is reached in the pre-authentication "
                             "protocol handshake, any host with RDP exposed and NLA not enforced "
                             "can be attacked by an unauthenticated remote client. Public tooling "
                             "reliably weaponises this into a bugcheck (BSOD) that reboots the "
                             "server, and Microsoft rated it as potentially permitting remote code "
                             "execution in kernel context. Its presence is a strong indicator that "
                             "the host is missing a decade of security updates and is likely "
                             "exposed to further critical RDP and SMB vulnerabilities."),
                cwe="CWE-416: Use After Free",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[f"Run `nmap -p {svc.port} --script rdp-vuln-ms12-020 {svc.ip}` — this safe check probes the vulnerable channel-handling logic without delivering the crash payload.",
                       "Observe the script report `State: VULNERABLE` (and the CVE-2012-0002 reference) in the output, which confirms the unpatched termdd.sys code path is reachable (detection only; do not send the DoS payload against production).",
                       f"If credentialed access is available, corroborate the missing patch by checking `systeminfo` / `wmic qfe list` on {svc.ip} for the absence of KB2621440 and KB2667402.",
                       f"Gauge blast radius by scanning the segment with `nmap -p {svc.port} --script rdp-vuln-ms12-020 --open <subnet>` to identify every other unpatched host that shares this pre-auth exposure."],
                impact="An unauthenticated attacker anywhere on the internal network can crash this host at will, forcing a kernel bugcheck and reboot that takes down whatever business service it runs (domain controller, RDS gateway, application server) and can be repeated to sustain an outage. Microsoft assessed the same use-after-free as potentially exploitable for remote code execution in kernel context, which would give SYSTEM-level control with no credentials. A vulnerable host also signals a broadly unpatched system, so this is typically an early beachhead an attacker uses before pivoting to credential theft and lateral movement.",
                remediation="Apply Microsoft security update MS12-020 (KB2621440 for the RDP RCE path and KB2667402 for the related terminal-services component), then reboot to load the patched termdd.sys. Enable NLA (see the NLA finding) so the vulnerable pre-authentication code is no longer reachable by anonymous clients, and restrict TCP 3389 to management jump hosts/VPN via host and network firewalls. Where the platform is out of support and cannot be patched, isolate it on a segmented VLAN with strict ACLs and prioritise decommissioning, and monitor for repeated abnormal RDP connection resets that indicate crash attempts.",
                evidence=self.grab(out, "ms12-020"),
                references=["https://nvd.nist.gov/vuln/detail/CVE-2012-0002",
                            "https://learn.microsoft.com/en-us/security-updates/securitybulletins/2012/ms12-020"],
            ))

        # 3) BlueKeep candidate (version-based advisory) ---------------------
        info = self.grab(out, "rdp-ntlm-info", 900)
        if re.search(r"Windows (7|Server 2008|XP|Server 2003)", out):
            findings.append(self.finding(
                svc,
                title="RDP Host Potentially Vulnerable to BlueKeep (CVE-2019-0708)",
                description=("BlueKeep (CVE-2019-0708) is a wormable pre-authentication "
                             "use-after-free in the RDP protocol's handling of the internal "
                             "`MS_T120` virtual channel. That channel is normally bound to a fixed "
                             "slot (channel 31), but the server fails to validate the channel "
                             "number a client requests, so an attacker can bind `MS_T120` to an "
                             "arbitrary channel; when the connection tears down, the object is "
                             "freed through one reference while a second dangling reference remains, "
                             "yielding a use-after-free in kernel memory that is groomable into "
                             "remote code execution as SYSTEM. No credentials or user interaction "
                             "are required, and because the exploit needs no authentication it is "
                             "self-propagating (wormable), as Microsoft warned by analogy to "
                             "EternalBlue/WannaCry. This host advertises a legacy platform "
                             "(Windows 7 / Server 2008 / XP / 2003) within the affected range, so "
                             "it is a version-based candidate — enforced NLA blocks the anonymous "
                             "path and the applicable KB fully removes it, so confirm patch and NLA "
                             "state before asserting exploitability."),
                cwe="CWE-416: Use After Free",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Run `nmap -p {svc.port} --script rdp-ntlm-info {svc.ip}` and record the reported `Product_Version` / OS build to confirm the platform falls in the affected Windows 7 / Server 2008 / XP / 2003 range.",
                    f"Check whether NLA is enforced (e.g. via `nmap -p {svc.port} --script rdp-enum-encryption {svc.ip}`); if CredSSP is required the wormable anonymous path is mitigated, which materially lowers real-world exploitability.",
                    "If a dedicated BlueKeep scanner is authorised, run it in detect-only mode (e.g. `nmap --script rdp-vuln-cve2019-0708` where available, or the Metasploit `cve_2019_0708_bluekeep` auxiliary in check mode) and observe a `VULNERABLE`/`appears vulnerable` verdict rather than launching the exploit module.",
                    "Correlate the exact build number against the CVE-2019-0708 patched-build list (KB4499175 and the platform-specific rollups) to distinguish a patched-but-legacy host from a genuinely exposed one.",
                    f"Gauge blast radius by scanning the segment (`nmap -p {svc.port} --open <subnet>`) for other legacy RDP hosts, since one exploitable machine gives a worm a foothold to reach every unpatched neighbour.",
                ],
                impact="If unpatched and NLA is not enforced, an unauthenticated attacker on the network can execute arbitrary code as SYSTEM on this host with no user interaction, and the wormable nature means a single compromised machine can automatically spread to every other vulnerable RDP host it can reach — the same propagation model that made WannaCry devastating. From SYSTEM the attacker can dump credentials with Mimikatz, move laterally to a domain controller, and deploy ransomware estate-wide within minutes. The legacy OS also indicates an end-of-life platform receiving no ongoing patches, compounding the risk.",
                remediation="Apply the CVE-2019-0708 update immediately (KB4499175 for Windows 7/Server 2008 R2, KB4500705 for the out-of-support XP/Server 2003 emergency patch, and the matching rollup for Server 2008), then reboot. As interim and defence-in-depth mitigation, enforce NLA (`UserAuthentication = 1`) so the vulnerable channel-binding path cannot be reached anonymously, and restrict TCP 3389 to VPN/jump hosts. Strategically, retire these end-of-life Windows versions and migrate the workloads to a supported OS; segment any that must remain onto an isolated VLAN with strict ACLs and enhanced monitoring for anomalous RDP channel activity.",
                evidence=info,
                references=["https://nvd.nist.gov/vuln/detail/CVE-2019-0708",
                            "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-0708"],
            ))

        # 4) Weak/self-signed certificate -----------------------------------
        if re.search(r"self-signed|Issuer:.*=.*\bCN=.*\b.*(WIN-|localhost)", out, re.I) or \
                "self signed" in out.lower():
            findings.append(self.finding(
                svc,
                title="RDP TLS Certificate Self-Signed / Not Trusted",
                description=("By default the Remote Desktop Session Host auto-generates a "
                             "self-signed certificate (subject `CN=<hostname>`, issuer identical to "
                             "subject) that is not chained to any Certificate Authority the "
                             "connecting clients trust. Because nothing anchors the certificate to "
                             "a trust root, an RDP client cannot cryptographically verify it is "
                             "talking to the genuine server — it can only show the user the generic "
                             "'The identity of the remote computer cannot be verified' warning, "
                             "which operators are conditioned to click through. This defeats the "
                             "server-authentication half of the TLS handshake: an attacker on the "
                             "network path (via ARP, LLMNR/NBT-NS, or DNS spoofing) can transparently "
                             "proxy the session or stand up a rogue RDP listener presenting its own "
                             "self-signed certificate, and the victim's client accepts it with the "
                             "same warning they always ignore. The risk is amplified when NLA/CredSSP "
                             "is not enforced, because CredSSP with a trusted certificate is what "
                             "would otherwise bind the session to a verified server identity and "
                             "block the man-in-the-middle."),
                cwe="CWE-295: Improper Certificate Validation",
                cvss_score=4.8,
                cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
                steps=[f"Run `nmap -p {svc.port} --script ssl-cert {svc.ip}` to retrieve the certificate the RDP service presents.",
                       "Observe that the `Issuer` and `Subject` are identical (typically `commonName=<hostname>`, often an auto-generated `WIN-xxxx` name) with no intermediate/root CA in the chain, which confirms the certificate is self-signed and untrusted.",
                       f"Manually corroborate with `openssl s_client -connect {svc.ip}:{svc.port} -showcerts </dev/null` and confirm a `verify error: self signed certificate` (return code 18) together with matching issuer/subject DN.",
                       "Note the key size and validity dates in the output to flag weak (1024-bit) or expired certificates that compound the trust problem.",
                       f"Gauge blast radius by scanning the segment (`nmap -p {svc.port} --script ssl-cert --open <subnet>`) to confirm whether the whole estate relies on per-host self-signed RDP certificates rather than an enterprise-CA-issued PKI."],
                impact="An attacker positioned on the network path can transparently man-in-the-middle an RDP session — or lure an administrator to a rogue listener — and, because clients cannot distinguish the real server from the impostor, capture the credentials typed into the logon prompt as well as clipboard, drive-redirection and session data. RDP credentials are frequently local-administrator or domain accounts, so a single captured logon commonly escalates into lateral movement and, from a domain admin session, full domain compromise. The routine 'cannot be verified' warning also erodes users' ability to notice a genuine attack.",
                remediation="Replace the auto-generated certificate with one issued by the internal enterprise CA: create/enable an RDP-specific certificate template and deploy it via the GPO `Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Security > Server authentication certificate template`, or bind a CA-issued certificate to RDP-Tcp by thumbprint. Ensure the CA root/intermediate chain is distributed to all clients (Group Policy Trusted Root store) so identity is actually validated, force the TLS security layer (`SecurityLayer = 2`) with High encryption, and enable NLA so CredSSP binds each session to the verified server. Use ECDSA P-256 or RSA-2048+ keys, keep certificates current via auto-enrolment, and monitor for unexpected certificate changes on RDP endpoints.",
                evidence=self.grab(out, "ssl-cert"),
                references=["https://cwe.mitre.org/data/definitions/295.html",
                            "https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/remote-desktop-listener-certificate-configurations"],
            ))

        if not findings:
            self.log(f"{svc.ip}:{svc.port} RDP: no issues detected")
        return findings
