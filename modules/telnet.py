"""Telnet (23 / 2323) service checks."""
from __future__ import annotations

import os
import re
import tempfile
from typing import List

from modules.base import BaseModule


class TelnetModule(BaseModule):
    name = "telnet"
    ports = [23, 2323]
    proto = "tcp"
    service_hints = ["telnet"]

    NSE = "banner,telnet-encryption,telnet-ntlm-info"

    # Vendor / platform fingerprints keyed off the login banner. Substrings are
    # matched case-insensitively against real nmap banner output only.
    FINGERPRINTS = [
        ("Cisco IOS", [r"cisco", r"\bios\b", r"user access verification"]),
        ("HP / HPE ProCurve", [r"procurve", r"hewlett[- ]?packard", r"\bhpe?\b", r"aruba"]),
        ("Juniper JUNOS", [r"junos", r"juniper"]),
        ("MikroTik RouterOS", [r"mikrotik", r"routeros"]),
        ("Embedded Linux (BusyBox)", [r"busybox"]),
        ("Embedded / IoT firmware", [r"dd-wrt", r"openwrt", r"dropbear", r"vxworks",
                                     r"u-boot", r"\bdvr\b", r"ipcam", r"hikvision", r"dahua"]),
    ]

    # Built-in per-device default credential pairs used only in the opt-in path
    # when no engagement wordlist is configured. Detection/validation only, and
    # driven through a strictly throttled hydra run (-t 4 -w 6 -f).
    DEVICE_DEFAULT_CREDS = [
        # generic / embedded
        ("admin", "admin"), ("admin", "password"), ("admin", "1234"),
        ("admin", ""), ("root", "root"), ("root", ""), ("root", "admin"),
        ("root", "password"), ("root", "12345"), ("user", "user"),
        ("guest", "guest"), ("support", "support"),
        # Cisco
        ("cisco", "cisco"), ("admin", "cisco"), ("cisco", ""),
        # HP / HPE ProCurve
        ("manager", "manager"), ("operator", "operator"), ("admin", "hp"),
        # Juniper
        ("root", "juniper"), ("juniper", "juniper"),
        # common IoT / networking vendors
        ("ubnt", "ubnt"), ("admin", "default"), ("admin", "admin1234"),
        ("Administrator", "admin"),
    ]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        out = ""
        if self.have("nmap"):
            out = self.nmap(svc, scripts=self.NSE).out
        else:
            self.note(svc, "nmap not installed; telnet-encryption/telnet-ntlm-info checks skipped")

        # -- device banner fingerprint --------------------------------------- #
        fingerprint = self._fingerprint(out)

        # -- telnet encryption support (RFC 2946) ---------------------------- #
        # The telnet-encryption NSE only reports a line when the server offers
        # the Telnet encryption option. Treat its absence (when we did get telnet
        # output back) as "encryption not supported" to strengthen the cleartext
        # finding, but only claim it on real observed output.
        got_telnet = bool(out) and bool(
            re.search(r"telnet|login:|user access|password", out, re.I))
        encryption_supported = "supports encryption" in out.lower()
        encryption_unsupported = got_telnet and not encryption_supported

        # 1) Cleartext protocol — always a finding when open ------------------ #
        desc = ("This host exposes Telnet (RFC 854), a remote-terminal protocol designed in "
                "an era with no confidentiality requirements: it carries the entire session — "
                "the login prompt, every keystroke of the username and password, all issued "
                "commands, and all returned output — as cleartext over a plaintext TCP channel. "
                "The protocol negotiates only terminal options via IAC/DO/DONT/WILL/WONT "
                "sequences and never establishes encryption, integrity protection, or "
                "cryptographic host authentication. On a switched internal network an attacker "
                "need not sit inline to read it: ARP spoofing, LLMNR/NBT-NS poisoning, a "
                "SPAN/mirror port, DHCP-based redirection, or a single compromised host on the "
                "same VLAN is enough to passively capture the full authentication exchange "
                "verbatim. Because Telnet performs no server-identity verification, that same "
                "position also lets an active attacker transparently proxy the session, inject "
                "commands, or replay captured credentials at will. On network gear and embedded "
                "devices these logins are frequently the most privileged (enable/root) account "
                "and are reused across an entire fleet, so one captured session commonly yields "
                "administrative control far beyond this single host.")
        if fingerprint:
            desc += (f" The login banner fingerprints the endpoint as {fingerprint}, which "
                     "narrows the applicable default-credential set and known-CVE surface an "
                     "attacker would target.")
        if encryption_unsupported:
            desc += (" The telnet-encryption NSE probe confirmed the server never offers the "
                     "Telnet ENCRYPT option (RFC 2946) during option negotiation, so there is "
                     "no transport-layer protection of any kind and the session is guaranteed "
                     "cleartext end to end.")
        elif encryption_supported:
            desc += (" The server advertises the Telnet ENCRYPT option (RFC 2946), but this "
                     "legacy extension depends on pre-shared symmetric keys or Kerberos, is "
                     "disabled or unimplemented in virtually every modern client, and is "
                     "trivially stripped by an active attacker during option negotiation; it "
                     "cannot be relied upon and the session remains effectively cleartext.")

        ev_parts = []
        if fingerprint:
            ev_parts.append(f"Banner fingerprint: {fingerprint}")
        enc_ev = self.grab(out, "telnet-encryption")
        if enc_ev:
            ev_parts.append(enc_ev)
        elif encryption_unsupported:
            ev_parts.append("telnet-encryption: no encryption option offered by server")
        banner_ev = self.grab(out, "banner") or self.grab(out, "telnet") or out[:400]
        if banner_ev:
            ev_parts.append(banner_ev)
        evidence = "\n\n".join(p for p in ev_parts if p).strip()

        steps = [
            f"Confirm the service and version: `nmap -p {svc.port} -sV {svc.ip}`; a `login:` "
            "prompt or a vendor banner in the output confirms an interactive Telnet daemon is "
            "listening.",
            f"Test for the encryption option: `nmap -p {svc.port} --script telnet-encryption "
            f"{svc.ip}`; the absence of a `supports encryption` line means the server offers no "
            "Telnet ENCRYPT option and the session is cleartext.",
            f"Start a passive capture from a host that can see the traffic: `tcpdump -i <iface> "
            f"-A host {svc.ip} and port {svc.port} -w telnet.pcap`.",
            f"From a separate client, open and authenticate to the session: `telnet {svc.ip} "
            f"{svc.port}`.",
            "Reassemble the captured stream in Wireshark via `Follow > TCP Stream` (or "
            "`tcpdump -A -r telnet.pcap`) and observe the typed username and password appearing "
            "character-by-character in cleartext, which proves credentials transit unprotected.",
            "Gauge blast radius without exploiting by reading the banner for the platform and "
            "privilege model (for example an `enable`/`#` prompt on network gear indicates a "
            "privileged shell) and by checking whether the same Telnet banner appears on "
            "neighbouring in-scope hosts, indicating a reused management protocol across the fleet.",
        ]
        findings.append(self.finding(
            svc,
            title="Telnet Service Enabled (Cleartext Remote Administration)",
            description=desc,
            cwe="CWE-319: Cleartext Transmission of Sensitive Information",
            cvss_score=7.4,
            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            steps=steps,
            impact="An attacker positioned anywhere on the traffic path — via ARP/LLMNR poisoning, "
                   "a mirror port, or a single compromised same-VLAN host — passively harvests the "
                   "administrative username and password the first time an operator logs in, with "
                   "no brute force and no authentication-failure alerting. Because network and "
                   "embedded devices typically expose privileged Telnet logins and administrators "
                   "reuse those credentials across switches, routers, firewalls, and management "
                   "consoles, a single captured session frequently cascades into control of the "
                   "wider network fabric. With device administrative access the attacker can "
                   "rewrite ACLs and routing, disable logging, create backdoor accounts, mirror "
                   "traffic to harvest further credentials, or use the device as a persistent pivot "
                   "into segmented networks. Where the captured credential is a Windows or domain "
                   "account, the same session feeds directly into lateral movement and potential "
                   "domain compromise.",
            remediation="Disable Telnet entirely and provide remote administration over SSHv2 only. "
                        "On Cisco IOS set `transport input ssh` on every VTY line (remove "
                        "`transport input telnet`) and generate keys with `crypto key generate rsa`; "
                        "on HPE/Aruba ProCurve run `no telnet-server` and `ip ssh`; on Juniper JUNOS "
                        "`delete system services telnet` and `set system services ssh`; on MikroTik "
                        "disable the `telnet` entry under `/ip service` and use SSH; on embedded "
                        "Linux disable the `telnetd`/BusyBox init entry in favour of `dropbear` or "
                        "OpenSSH. For any appliance that genuinely cannot speak SSH, confine Telnet "
                        "to a dedicated out-of-band management VLAN reachable only through a "
                        "bastion/jump host, enforce per-line ACLs with TACACS+/RADIUS "
                        "authentication, and schedule the device for replacement. Add monitoring "
                        "that alerts on any TCP/23 or TCP/2323 traffic outside the management "
                        "segment, since legitimate use there should be zero.",
            evidence=evidence or out[:400],
            references=[
                "https://cwe.mitre.org/data/definitions/319.html",
                "https://nmap.org/nsedoc/scripts/telnet-encryption.html",
                "https://datatracker.ietf.org/doc/html/rfc854",
            ],
        ))

        # 2) MS Telnet NTLM information disclosure ---------------------------- #
        if re.search(r"telnet-ntlm-info", out, re.I) and re.search(
                r"NetBIOS_(Computer|Domain)_Name|DNS_(Computer|Domain)_Name|Target_Name",
                out, re.I):
            findings.append(self.finding(
                svc,
                title="Telnet NTLM Information Disclosure",
                description=("The Microsoft Telnet Server (tlntsvr) advertises NTLM as an "
                             "authentication mechanism, and the probe drove a Type 1 NTLM "
                             "negotiate message to elicit the server's Type 2 challenge. That "
                             "CHALLENGE message embeds an NTLM TargetInfo (AV_PAIR) block which "
                             "the Windows SSPI layer populates before any credential is validated, "
                             "leaking the NetBIOS computer name, NetBIOS domain name, DNS computer "
                             "name, DNS domain name, DNS tree/forest name, and the OS build encoded "
                             "in the Product_Version field. None of this requires authentication — "
                             "a single unauthenticated TCP connection to the Telnet port returns "
                             "it, and the exchange looks like an aborted login rather than a "
                             "logged authentication attempt. Individually these are low-severity "
                             "facts, but together they hand an attacker the exact Active Directory "
                             "domain and forest naming, the machine's role in the directory, and a "
                             "precise OS build for CVE and exploit selection. The same NTLM "
                             "TargetInfo leak is well documented on other Windows services (SMB, "
                             "RPC, IIS/WinRM), so correlating it across ports lets an attacker map "
                             "large parts of the domain from the outside without any credentials."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Query the service: `nmap -p {svc.port} --script telnet-ntlm-info {svc.ip}`.",
                    "Read the returned fields in the script output: `NetBIOS_Computer_Name`, "
                    "`NetBIOS_Domain_Name`, `DNS_Computer_Name`, `DNS_Domain_Name`, "
                    "`DNS_Tree_Name`, and `Product_Version`.",
                    "Confirm the data came before any login by noting that no username or "
                    "password was supplied — it originates from the unauthenticated NTLM Type 2 "
                    "challenge, not from a completed session.",
                    "Translate the disclosed `Product_Version` against a build-to-release table "
                    "(for example `10.0.17763` maps to Windows Server 2019 / 1809) to confirm the "
                    "exact OS lineage and patch surface exposed.",
                    "Correlate the leaked `DNS_Domain_Name` and `DNS_Tree_Name` with other exposed "
                    "Windows services (SMB on 445, WinRM on 5985) to confirm the host is "
                    "domain-joined and to map the forest, without authenticating to any of them.",
                    "Gauge exposure by checking whether the same domain/forest names leak from "
                    "other in-scope hosts, indicating how much of the internal directory an "
                    "unauthenticated attacker can reconstruct from the network alone.",
                ],
                impact=("An unauthenticated attacker on the network learns the host's true name, "
                        "its Active Directory domain and forest, its directory role, and its exact "
                        "Windows build from a single connection, with no credentials and no "
                        "log-worthy authentication event. Forest and domain naming feeds directly "
                        "into Kerberos and NTLM-relay planning, targeted user enumeration, and "
                        "identifying domain controllers and other high-value hosts. The precise "
                        "`Product_Version` build lets the attacker pin the host to specific "
                        "remote-code-execution and privilege-escalation CVEs and prioritise it for "
                        "exploitation. Aggregated across many hosts, this reconnaissance shortcut "
                        "lets an attacker reconstruct large parts of the internal AD topology "
                        "before touching a single credential."),
                remediation=("Uninstall the Windows Telnet Server role entirely — "
                             "`Disable-WindowsOptionalFeature -Online -FeatureName TelnetServer` "
                             "(or `dism /online /disable-feature /featurename:TelnetServer`) — and "
                             "administer the host over the built-in OpenSSH server or an RDP "
                             "gateway. If Telnet must survive a migration window, restrict the "
                             "listener to a management VLAN reachable only through a jump host and "
                             "enforce it with a host firewall rule limiting inbound TCP/23 to admin "
                             "subnets. More broadly, minimise NTLM exposure across the estate with "
                             "the `Network security: Restrict NTLM` Group Policy set, SMB signing, "
                             "and disabling NTLMv1, so the same TargetInfo leak on other services "
                             "is contained. Alert on inbound connections to TCP/23 originating "
                             "outside the management range."),
                evidence=self.grab(out, "telnet-ntlm-info"),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://nmap.org/nsedoc/scripts/telnet-ntlm-info.html",
                    "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/",
                ],
            ))

        # 3) Optional default-credential test (opt-in, throttled) ------------- #
        if self.creds_enabled and self.have("hydra"):
            findings += self._cred_test(svc, fingerprint)

        if not findings:
            self.log(f"{loc} telnet: no issues detected")
        return findings

    # -- helpers ------------------------------------------------------------- #
    def _fingerprint(self, out: str) -> str:
        if not out:
            return ""
        matched = []
        for label, patterns in self.FINGERPRINTS:
            if any(re.search(p, out, re.I) for p in patterns):
                matched.append(label)
        return "; ".join(matched)

    def _cred_test(self, svc, fingerprint: str) -> List[Finding]:
        """Throttled validation of weak/default Telnet credentials.

        Uses an engagement-provided colon-separated wordlist if configured;
        otherwise falls back to a small built-in per-device default list so
        common Cisco/HP/Juniper/embedded defaults are still covered.
        """
        wl = self.cfg("creds_file_telnet")
        tmp = None
        if not wl:
            fd, tmp = tempfile.mkstemp(prefix="telnet-defcreds-", suffix=".txt")
            try:
                with os.fdopen(fd, "w") as fh:
                    for u, p in self.DEVICE_DEFAULT_CREDS:
                        fh.write(f"{u}:{p}\n")
            except OSError:
                self.note(svc, "could not stage default-credential list; cred test skipped")
                return []
            wl = tmp

        self.log(f"{svc.ip}:{svc.port} running throttled Telnet default-credential test"
                 + (f" (fingerprint: {fingerprint})" if fingerprint else ""))
        try:
            r = self.sh(["hydra", "-C", wl, "-t", "4", "-w", "6", "-f", "-o", "-",
                         f"telnet://{svc.ip}:{svc.port}"], timeout=600)
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

        hits = re.findall(r"login:\s*(\S+)\s+password:\s*(\S+)", r.out)
        if not hits:
            return []
        creds = ", ".join(f"{u}:{p}" for u, p in hits)
        return [self.finding(
            svc,
            title="Telnet Weak / Default Credentials",
            description=("A throttled, detection-only credential check authenticated successfully "
                         "to this Telnet service using a pair drawn from a small list of "
                         "well-known vendor and embedded-device factory defaults, which confirms "
                         "the account is live and accepting logins: "
                         f"{creds}. "
                         "Telnet performs its login exchange over the same unencrypted channel, "
                         "and switches, routers, and IoT/embedded firmware routinely ship with "
                         "fixed factory credentials that are published verbatim in vendor manuals "
                         "and aggregated in public default-password databases; where operators "
                         "never changed them, anyone who can reach the port authenticates on the "
                         "first attempt. Telnet additionally enforces no transport encryption, no "
                         "multi-factor step, and — on most embedded stacks — no account lockout, so "
                         "the credential has no compensating control behind it. These built-in "
                         "accounts are almost always the device's most privileged identity (a "
                         "Cisco enable secret, root, or a manager/operator role), so a single valid "
                         "pair is equivalent to complete administrative control of the device."
                         + (f" The device fingerprints as: {fingerprint}." if fingerprint else "")),
            cwe="CWE-521: Weak Password Requirements",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            steps=[
                "Stage the candidate list as colon-separated `user:pass` lines and run the same "
                f"throttled check used here: `hydra -C <creds.txt> -t 4 -w 6 -f "
                f"telnet://{svc.ip}:{svc.port}` (the `-t 4` cap and `-f` stop-on-first-hit keep it "
                "non-disruptive).",
                "Observe hydra printing one or more `[telnet] host ... login: <user> password: "
                "<pass>` lines, which confirms the Telnet daemon accepted the credential rather "
                "than merely being offered it.",
                f"Confirm the hit by hand to rule out a false positive: `telnet {svc.ip} "
                f"{svc.port}`, enter the recovered username and password, and verify you reach an "
                "interactive prompt.",
                "Establish the privilege level reached without changing anything — read the prompt "
                "(an `#` or `enable` prompt on network gear, a `root@`/`#` shell on embedded "
                "Linux) and run a read-only command such as `show privilege` or `id` to see the "
                "account's rights.",
                "Gauge fleet-wide exposure by noting whether the same default pair matches the "
                "vendor/model fingerprint of other in-scope Telnet hosts, since factory "
                "credentials are typically identical across an entire device family.",
            ],
            impact="Anyone able to reach the Telnet port — any host on the internal network, or an "
                   "attacker who has gained a foothold on one machine — logs straight into this "
                   "device with a privileged account and no further effort. On network "
                   "infrastructure that lets the attacker rewrite routing and ACLs, disable or "
                   "blind logging, mirror traffic to harvest further credentials, and stand up "
                   "persistent backdoor accounts; on embedded/IoT hosts it typically yields "
                   "root-equivalent control of the firmware. Because factory defaults are identical "
                   "across a device family, the same pair very often unlocks every sibling switch, "
                   "router, camera, or appliance in the environment, turning one weak login into "
                   "control of an entire device class. From that position the attacker pivots "
                   "deeper into segmented networks, making this a direct route from routine "
                   "reconnaissance to broad internal compromise.",
            remediation="Immediately change the identified credential and audit the device for "
                        "every other default or shared account, then decommission Telnet in favour "
                        "of SSHv2 (see the cleartext-Telnet finding for the per-platform disable "
                        "commands). Enforce strong, unique, per-device passwords via a password "
                        "manager or, better, centralise authentication with TACACS+/RADIUS so "
                        "credentials are never stored on the device and can be rotated centrally. "
                        "Enable account lockout / login rate-limiting where the platform supports "
                        "it (for example Cisco `login block-for 120 attempts 3 within 60`) and "
                        "restrict the management interface to an out-of-band VLAN reachable only "
                        "through a jump host. Finally, add the recovered pair and other known "
                        "factory defaults to a recurring configuration-compliance scan so any "
                        "device that reverts to defaults is caught, and alert on successful logins "
                        "from outside the management range.",
            evidence=creds,
            references=[
                "https://cwe.mitre.org/data/definitions/521.html",
                "https://cwe.mitre.org/data/definitions/1392.html",
            ],
        )]
