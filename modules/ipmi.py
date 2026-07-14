"""IPMI / BMC (623/udp) service checks.

Baseboard Management Controllers (iDRAC, iLO, IMM, CIMC, Supermicro IPMI, etc.)
expose the IPMI RMCP protocol on UDP 623. Detection is nmap-driven (ipmi-version,
ipmi-cipher-zero) and strictly read-only: we never issue chassis power/boot
commands, never write BMC configuration, and never crack recovered RAKP hashes.
"""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule
from core.finding import Finding

# Well-known factory BMC credentials, keyed by the vendor that ships them. Only
# ever used read-only (ipmitool `mc info`) and only when creds testing is opted
# in. Kept deliberately small so the lanplus probe stays throttled.
DEFAULT_BMC_CREDS = [
    ("ADMIN", "ADMIN"),        # Supermicro IPMI
    ("root", "calvin"),        # Dell iDRAC
    ("admin", "admin"),        # generic / ASRock / AMI MegaRAC
    ("USERID", "PASSW0RD"),    # IBM/Lenovo IMM (zero, not letter O)
]


class IPMIModule(BaseModule):
    name = "ipmi"
    ports = [623]
    proto = "udp"
    service_hints = ["asf-rmcp", "ipmi"]

    NSE = "ipmi-version,ipmi-cipher-zero"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        out = ""

        if self.have("nmap"):
            out = self.nmap(svc, scripts=self.NSE, sv=True, timeout=240).out
        else:
            self.note(svc, "nmap not installed; IPMI NSE detection skipped")

        # 1) Cipher 0 authentication bypass ---------------------------------- #
        # ipmi-cipher-zero reports the RMCP+ cipher-suite-0 flaw as VULNERABLE
        # when the BMC establishes a session with no authentication payload.
        if re.search(r"ipmi-cipher-zero", out, re.I) and \
                re.search(r"ipmi-cipher-zero.*VULNERABLE", out, re.I | re.S):
            findings.append(self.finding(
                svc,
                title="IPMI 2.0 Cipher Zero Authentication Bypass",
                description=(
                    "IPMI 2.0 negotiates its RMCP+ RAKP session-establishment handshake using a "
                    "set of cipher suites, and cipher suite 0 is a special no-op suite that "
                    "selects no authentication, integrity, or confidentiality algorithm — it "
                    "exists only for local provisioning and vendor bring-up, not for network use. "
                    "When a BMC leaves cipher suite 0 enabled on its LAN channel, the RAKP "
                    "exchange completes and hands the client an active session even though the "
                    "authentication payload is empty, because suite 0 specifies no HMAC for the "
                    "BMC to validate — the password is quite literally never checked. Any attacker "
                    "who can reach UDP 623 supplies a real or guessed username with a blank "
                    "password and receives a session at whatever privilege the channel grants, "
                    "which on almost every platform is ADMINISTRATOR. That session exposes the "
                    "full IPMI command set: enumerating and re-provisioning user accounts, chassis "
                    "power and boot-device control, serial-over-LAN, and virtual-media redirect. "
                    "Because the BMC is an independent embedded computer with out-of-band access "
                    "to the host motherboard, this single misconfiguration is the difference "
                    "between an anonymous packet on the wire and complete physical-server control."),
                cwe="CWE-287: Improper Authentication",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Confirm a live BMC is listening on the RMCP port: `nmap -sU -p {svc.port} -sV {svc.ip}` — a response identifying `asf-rmcp`/IPMI confirms the target speaks RMCP over UDP {svc.port}.",
                    f"Run the read-only cipher-zero probe: "
                    f"`nmap -sU -p {svc.port} --script ipmi-cipher-zero {svc.ip}`.",
                    "Observe the script report the state as `VULNERABLE`; the NSE opens a "
                    "cipher-suite-0 RAKP session purely to test that the BMC accepts it and closes "
                    "it again without issuing any BMC command.",
                    f"Corroborate with a native client, read-only: `ipmitool -I lanplus -C 0 -H {svc.ip} -p {svc.port} -U root -P '' mc info` "
                    "returning Manufacturer/Firmware/Device ID fields proves a session was granted "
                    "with no password (`-C 0` selects cipher 0, `-P ''` sends an empty auth payload).",
                    "Gauge blast radius safely by noting the privilege level of the granted "
                    "session — a cipher-0 login negotiated at ADMINISTRATOR (rather than "
                    "USER/OPERATOR) means full account and chassis control is exposed to any "
                    "anonymous client.",
                    f"Do NOT issue chassis power/boot, user-management or virtual-media commands "
                    f"against production; note that `ipmitool -I lanplus -C 0 -H {svc.ip} -U <any> -P '' user list` "
                    "would enumerate accounts, then report the finding for remediation.",
                ],
                impact=(
                    "This is a pre-authentication, network-reachable path to full administrative "
                    "control of the server's management plane, which is why it scores critical. An "
                    "attacker on the same segment — or anywhere UDP 623 is routed — can create a "
                    "persistent backdoor BMC account, reset existing operator passwords, and power-"
                    "cycle the physical host at will. Mounting an attacker-hosted ISO over virtual "
                    "media lets them boot a rescue/live image and read or overwrite the host's "
                    "disks, bypassing every operating-system access control once the machine is "
                    "booted for them. Because BMCs typically share firmware images and credentials "
                    "across an entire rack or datacenter, a single cipher-0 controller commonly "
                    "generalizes into control of every identical chassis — turning one finding into "
                    "fleet-wide compromise and a persistent foothold beneath the OS that survives "
                    "reinstalls."),
                remediation=(
                    "Disable cipher suite 0 on every LAN channel — with ipmitool the pattern is to "
                    "set that suite's maximum privilege to no-access (for example "
                    "`ipmitool lan set <channel> cipher_privs XXXXXXXXXXXXXXXX`, where each "
                    "position maps a cipher suite and `X` blocks it), or clear it in the BMC web "
                    "UI's IPMI-over-LAN settings. Where the platform supports it, disable the "
                    "legacy IPMI-over-LAN stack entirely and manage the controller through its "
                    "authenticated Redfish/HTTPS interface instead. Apply current vendor BMC "
                    "firmware, since newer builds ship with cipher 0 disabled by default. As "
                    "defense-in-depth, place all BMC/management NICs on a dedicated out-of-band "
                    "VLAN reachable only from a hardened jump host, ACL UDP 623 to that management "
                    "station, and alert on RMCP+ session establishment from any other source."),
                evidence=self.grab(out, "ipmi-cipher-zero", 600),
                references=[
                    "https://cwe.mitre.org/data/definitions/287.html",
                    "https://nmap.org/nsedoc/scripts/ipmi-cipher-zero.html",
                    "https://www.rapid7.com/blog/post/2013/07/02/a-penetration-testers-guide-to-ipmi-and-bmcs/",
                ],
            ))

        # 2) RAKP RMCP+ remote password hash disclosure (CVE-2013-4786) ------ #
        # This is a design flaw of the IPMI 2.0 RAKP handshake: the BMC returns a
        # salted HMAC of the user's password to any unauthenticated requester
        # during RAKP message 2, before authentication completes. It therefore
        # applies to essentially every IPMI 2.0 BMC. ipmi-version confirms the BMC
        # speaks IPMI 2.0; we do NOT capture or crack any hash.
        v2 = re.search(r"ipmi-version", out, re.I) and \
            re.search(r"IPMI-?2\.0|Level:.*2\.0", out, re.I)
        if v2:
            findings.append(self.finding(
                svc,
                title="IPMI RAKP Remote Password Hash Disclosure (CVE-2013-4786)",
                description=(
                    "IPMI 2.0 authenticates clients with the RMCP+ RAKP (Remote Authenticated "
                    "Key-Exchange Protocol) handshake, and by design RAKP message 2 — the BMC's "
                    "reply during session setup — carries an HMAC keyed with the account password "
                    "over the exchanged session data, which the client uses to authenticate the "
                    "server. The specification requires the BMC to emit this HMAC as soon as it "
                    "receives a RAKP message 1 naming a valid user, before the client has proven "
                    "it knows anything. An unauthenticated attacker can therefore send a RAKP 1 "
                    "for a known or default account name (ADMIN, root, admin, USERID) and harvest "
                    "a salted SHA1 or MD5 HMAC of that account's password straight off the wire. "
                    "That HMAC is an offline-crackable representation of the password: fed to "
                    "hashcat (mode 7300, RAKP HMAC-SHA1) or John the Ripper it yields weak or "
                    "default passwords at billions of guesses per second, with no lockout because "
                    "nothing was ever submitted to the BMC to authenticate against. Catalogued as "
                    "CVE-2013-4786, this is a flaw in the IPMI 2.0 protocol itself rather than any "
                    "one vendor's implementation, so it affects virtually every IPMI 2.0 BMC. This "
                    "check is detection only: the module merely confirms the BMC advertises IPMI "
                    "2.0 — no hash was captured and NO cracking was attempted."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm the BMC advertises IPMI 2.0: "
                    f"`nmap -sU -p {svc.port} --script ipmi-version {svc.ip}` — the output lists "
                    "`IPMI-2.0` and the channel authentication types, confirming the RAKP "
                    "handshake is in use.",
                    "Understand the mechanism: RAKP message 2 returns a password HMAC for any "
                    "valid username to an unauthenticated requester, so no session or credential "
                    "is needed to solicit a hash.",
                    f"Demonstrate hash disclosure safely with the Metasploit scanner (it requests "
                    f"RAKP 2 and records the HMAC, it does not log in): set `RHOSTS {svc.ip}` and "
                    "run `auxiliary/scanner/ipmi/ipmi_dumphashes`.",
                    "Observe the module return a `<user>:<salt>:<hash>` line for each account that "
                    "exists, which proves the hash was disclosed pre-authentication.",
                    "Gauge blast radius by noting which account names return a hash — a hit on a "
                    "default name (ADMIN/root/USERID) means a well-known password is likely and "
                    "cracking would be near-instant.",
                    "Do NOT run offline cracking during the assessment. Record that IPMI 2.0 "
                    "RAKP hash disclosure is present and report it for remediation.",
                ],
                impact=(
                    "Any unauthenticated host that can send UDP to port 623 can walk a list of "
                    "common BMC account names and pull an offline-crackable password hash for each "
                    "one that exists — no credentials, no lockout, and nothing logged as a failed "
                    "login. Default or weak BMC passwords fall in seconds against a wordlist, and "
                    "even moderately strong ones are exposed to sustained GPU cracking. A recovered "
                    "password grants full administrative control of the BMC — chassis power and "
                    "boot control, serial-over-LAN, virtual-media redirect, and account management "
                    "— and, because the BMC sits beneath the host OS with its own network stack, a "
                    "route into the running server itself. Since a single BMC password is very "
                    "often reused across an entire rack or the whole management fleet, one cracked "
                    "hash typically unlocks lights-out control of many identical servers at once."),
                remediation=(
                    "This weakness is baked into the IPMI 2.0 RAKP handshake and cannot be fully "
                    "patched, so the fix is to make the disclosed hash worthless and to shrink who "
                    "can request it. Set a long (20+ character), random, unique password on every "
                    "BMC account so offline cracking is computationally infeasible, and delete or "
                    "disable default and unused accounts (ADMIN, root, USERID, admin) so their "
                    "hashes cannot be solicited at all. Confine UDP 623 to a dedicated out-of-band "
                    "management VLAN protected by strict ACLs that permit only the management "
                    "station, and where the platform allows it disable IPMI-over-LAN in favour of "
                    "the vendor's authenticated Redfish/HTTPS interface. Finally, monitor for "
                    "RMCP+/RAKP traffic sourced from anything other than approved management hosts, "
                    "which is a strong indicator of hash-harvesting activity."),
                evidence=self.grab(out, "ipmi-version", 500),
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2013-4786",
                    "https://nmap.org/nsedoc/scripts/ipmi-version.html",
                    "https://www.rapid7.com/blog/post/2013/07/02/a-penetration-testers-guide-to-ipmi-and-bmcs/",
                ],
            ))

        # 3) Default BMC credentials (opt-in, read-only) --------------------- #
        if self.creds_enabled:
            findings += self._cred_test(svc)

        if not findings:
            self.log(f"{loc} ipmi: no issues detected")
        return findings

    def _cred_test(self, svc) -> List[Finding]:
        """Read-only check for factory-default BMC credentials via ipmitool.

        Uses `mc info` (a read-only query) over lanplus, one credential pair at a
        time, stopping at the first that authenticates. No chassis/user/config
        commands are issued.
        """
        if not self.have("ipmitool"):
            self.note(svc, "ipmitool not installed; default-credential check skipped")
            return []

        self.log(f"{svc.ip}:{svc.port} running read-only default-BMC-credential check")
        hit = None
        evidence = ""
        for user, pw in DEFAULT_BMC_CREDS:
            r = self.sh(["ipmitool", "-I", "lanplus", "-H", svc.ip,
                         "-p", str(svc.port), "-U", user, "-P", pw, "mc", "info"],
                        timeout=40)
            combined = r.out + "\n" + getattr(r, "err", "")
            authed = re.search(r"Firmware Revision|Manufacturer (Name|ID)|Device ID",
                               combined, re.I) and not re.search(
                r"Error|Unable to establish|RAKP 2 (HMAC|message) is invalid|"
                r"password (invalid|verification)", combined, re.I)
            if authed:
                hit = (user, pw)
                evidence = self.grab(combined, "Device ID", 500) or combined.strip()[:500]
                break

        if not hit:
            return []

        user, pw = hit
        return [self.finding(
            svc,
            title="IPMI/BMC Default Administrative Credentials",
            description=(
                f"The baseboard management controller accepted a factory-default credential "
                f"pair, `{user}:{pw}`, over an IPMI 2.0 lanplus (RMCP+) session — meaning the BMC "
                "was deployed and left with the password its vendor ships from the factory. Every "
                "major BMC family has a well-known default (Supermicro `ADMIN:ADMIN`, Dell iDRAC "
                "`root:calvin`, Lenovo/IBM IMM `USERID:PASSW0RD`, generic AMI MegaRAC "
                "`admin:admin`), all publicly catalogued in vendor manuals and credential lists, "
                "so this is among the first things an attacker sprays across UDP 623 on an "
                "internal network. The account almost always carries ADMINISTRATOR privilege, "
                "granting the full IPMI command set: user management, chassis power and boot-"
                "device selection, serial-over-LAN, and virtual-media redirect. Because the BMC "
                "is an autonomous microcontroller with its own OS and a dedicated out-of-band path "
                "to the host motherboard, this login is equivalent to standing at the machine's "
                "console with the power button in hand. Verification here was strictly read-only — "
                "a single `ipmitool ... mc info` query — and no power, boot, virtual-media, user "
                "or configuration commands were issued."),
            cwe="CWE-1392: Use of Default Credentials",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            steps=[
                f"Confirm a BMC is listening on the RMCP port: `nmap -sU -p {svc.port} -sV {svc.ip}` — an `asf-rmcp`/IPMI response identifies the management controller and, with `ipmi-version`, its vendor.",
                f"Authenticate read-only with the vendor default pair over lanplus: "
                f"`ipmitool -I lanplus -H {svc.ip} -p {svc.port} -U {user} -P {pw} mc info`.",
                "Observe the BMC return `Manufacturer Name`, `Firmware Revision` and `Device ID` "
                "fields rather than an `Error`/`RAKP 2 HMAC is invalid` message, confirming the "
                "credentials were accepted at a privileged level.",
                f"Enumerate the privilege the session holds without changing anything: "
                f"`ipmitool -I lanplus -H {svc.ip} -p {svc.port} -U {user} -P {pw} channel getaccess 1` "
                "reports the account's channel privilege limit (ADMINISTRATOR = full control).",
                "Gauge blast radius by checking whether the same default pair is accepted on the "
                "other BMCs discovered in scope — controllers are typically imaged identically "
                "across a rack, so one hit usually implies many.",
                "Do NOT run power, boot, user-management or virtual-media commands against "
                "production; report the default credentials for immediate rotation.",
            ],
            impact=(
                "A default-credential BMC is full, immediate administrative control of the "
                "server's management plane for anyone who can reach UDP 623 — no cracking, no "
                "exploit, just a documented username and password. The attacker can power-cycle or "
                "reset the physical host, change its boot order, and mount attacker-controlled "
                "virtual media to boot a live image that reads or rewrites the host disks, "
                "defeating every operating-system access control beneath it. They can add a "
                "persistent backdoor BMC account that survives OS reinstalls and, on most "
                "platforms, use the BMC's KVM/console and host bridging to land code on the "
                "running operating system itself. Because organizations image BMCs identically "
                "across whole racks and reuse the same default, a single confirmed pair usually "
                "unlocks lights-out administrative control of every matching chassis in the "
                "datacenter — a fleet-wide compromise beneath the OS."),
            remediation=(
                "Immediately rotate every BMC account to a long, unique, random password and "
                "delete or disable the vendor default accounts (`ADMIN`, `root`, `USERID`, "
                "`admin`) rather than merely renaming them. Enrol the BMCs in centralized "
                "credential management (a vault, or the vendor's directory/RADIUS integration) so "
                "passwords are unique per device and rotated on a schedule, and make a factory-"
                "default-credential check part of the server build/provisioning gate so no "
                "controller reaches the network with shipped defaults. Isolate management "
                "interfaces on a dedicated out-of-band VLAN, ACL UDP 623 to the management station "
                "only, and apply current BMC firmware. Finally, alert on IPMI authentication from "
                "any non-management source and on the creation of new BMC accounts, which flags "
                "both exploitation and post-compromise persistence."),
            evidence=(f"Authenticated with default credentials {user}:{pw}\n" + evidence).strip(),
            references=[
                "https://cwe.mitre.org/data/definitions/1392.html",
                "https://www.rapid7.com/blog/post/2013/07/02/a-penetration-testers-guide-to-ipmi-and-bmcs/",
                "https://www.kb.cert.org/vuls/id/843044",
            ],
        )]
