"""POP3 (110 / 995) and IMAP (143 / 993) mailbox-access service checks.

Detection/validation only: capability and NTLM-info enumeration via nmap NSE,
cleartext-transport detection, and POP3 USER-command user-enumeration exposure.
Optional, opt-in, throttled default-credential testing via hydra.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule

POP3_NSE = "pop3-capabilities,pop3-ntlm-info,ssl-cert"
IMAP_NSE = "imap-capabilities,imap-ntlm-info,ssl-cert"


class POP3Module(BaseModule):
    name = "pop3"
    ports = [110, 995]
    proto = "tcp"
    service_hints = ["pop3", "pop3s"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; POP3 checks skipped")
            return findings

        out = self.nmap(svc, scripts=POP3_NSE).out
        caps_ran = "pop3-capabilities" in out

        # 1) Cleartext transport on 110 (no STLS/STARTTLS offered) ------------
        if svc.port == 110 and caps_ran and not re.search(r"\bSTLS\b", out, re.I):
            findings.append(self.finding(
                svc,
                title="POP3 Offers No STLS/STARTTLS (Cleartext Mailbox Access)",
                description=(
                    "This POP3 service (RFC 1939) on port 110 accepts mailbox logins over a "
                    "plaintext TCP control channel and does not advertise the STLS capability "
                    "(POP3's in-band STARTTLS upgrade, RFC 2595), so a client has no way to "
                    "negotiate transport encryption before it authenticates. As a result the "
                    "USER and PASS commands, or the base64-encoded blob of any SASL LOGIN/PLAIN "
                    "exchange, together with the full RETR byte stream of every message body and "
                    "attachment, cross the wire as trivially recoverable cleartext. Even where "
                    "APOP or CRAM-MD5 is offered, those protect only the password hash, leave "
                    "message content exposed, and remain crackable offline. On a switched internal "
                    "network the attacker need not sit inline: ARP or LLMNR/NBT-NS spoofing, a "
                    "SPAN/mirror port, a compromised host on the same VLAN, or a rogue device on an "
                    "open switchport is enough to passively record the session. Because staff "
                    "overwhelmingly reuse one directory password across mail, VPN, and workstation "
                    "logon, a single captured POP3 credential usually unlocks far more than the "
                    "mailbox itself."),
                cwe="CWE-319: Cleartext Transmission of Sensitive Information",
                cvss_score=5.9,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm the port is open and identify the daemon: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Enumerate advertised capabilities: `nmap -p {svc.port} --script pop3-capabilities {svc.ip}`.",
                    "Observe that the returned capability list does NOT include `STLS`, which "
                    "confirms no in-band TLS upgrade is offered.",
                    f"Manually verify by connecting: `nc {svc.ip} {svc.port}` and issuing `CAPA`; "
                    "note the multiline response contains no `STLS` line.",
                    "Confirm the login is cleartext by observing that a `USER <name>` / "
                    "`PASS <secret>` sequence is accepted directly on the plaintext channel with no "
                    "encryption negotiated.",
                    f"Gauge exposure safely by capturing your own test authentication on a "
                    f"mirror/host interface: `sudo tcpdump -i any -A 'tcp port {svc.port} and host "
                    f"{svc.ip}'`, then confirm the `USER`/`PASS` tokens appear verbatim in the "
                    "plaintext packet bytes.",
                ],
                impact=(
                    "An attacker with any passive foothold on the broadcast domain can lift the "
                    "mailbox username and password verbatim and download the victim's entire "
                    "message store, including password-reset emails, invoices, contracts, and "
                    "internal correspondence. Captured mail routinely contains embedded "
                    "credentials, portal reset links, and one-time codes that enable takeover of "
                    "further accounts. Because the same secret is typically the user's Active "
                    "Directory / SSO password, one sniffed POP3 login often becomes authenticated "
                    "access to file shares, webmail, and remote-access gateways. Sustained "
                    "monitoring of the plaintext port compounds this into a growing credential set "
                    "that fuels lateral movement across the estate."),
                remediation=(
                    "Disable plaintext authentication and require an encrypted channel before any "
                    "credential is accepted: on Dovecot set `disable_plaintext_auth = yes` and "
                    "`ssl = required`, install a valid CA-signed certificate, and either enable "
                    "STLS on 110 or, preferably, retire port 110 and offer only implicit-TLS "
                    "POP3S on 995. Enforce TLS 1.2+ with modern ciphers and disable legacy "
                    "SSLv3/TLS 1.0. As defense in depth, confine mailbox access to management "
                    "VLANs, rotate any credentials that may already have traversed the cleartext "
                    "port, and alert on any authentication arriving on the plaintext listener."),
                evidence=self.grab(out, "pop3-capabilities") or out[:400],
                references=[
                    "https://cwe.mitre.org/data/definitions/319.html",
                    "https://nmap.org/nsedoc/scripts/pop3-capabilities.html",
                    "https://www.rfc-editor.org/rfc/rfc2595",
                ],
            ))

        # 2) NTLM information disclosure -------------------------------------
        if "pop3-ntlm-info" in out and re.search(
                r"NetBIOS_(Domain|Computer)_Name|DNS_(Domain|Computer)_Name|Target_Name", out):
            findings.append(self.finding(
                svc,
                title="POP3 NTLM Authentication Leaks Host and Domain Information",
                description=(
                    "The POP3 service accepts `AUTH NTLM` and, when a client sends only the "
                    "NTLMSSP Type-1 (NEGOTIATE) token, the server replies with an NTLMSSP Type-2 "
                    "(CHALLENGE) message before any credential is supplied. That challenge embeds "
                    "a Target Information (AV_PAIR) block which the server populates from its "
                    "Windows/Active Directory identity, disclosing the NetBIOS domain and computer "
                    "names, the DNS domain and fully-qualified hostname, and — via the Version "
                    "field — the exact OS build number. None of this requires authentication; a "
                    "single anonymous negotiation reveals it. The leak persists because the "
                    "connector answers anonymous NTLM to stay compatible with SSO mail clients, "
                    "but in doing so it hands internal topology to anyone who can reach the port. "
                    "This is precisely the exchange nmap's `pop3-ntlm-info` script automates."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Trigger and parse the NTLM challenge: `nmap -p {svc.port} --script "
                    f"pop3-ntlm-info {svc.ip}`.",
                    "Observe the script decoding fields such as `NetBIOS_Domain_Name`, "
                    "`NetBIOS_Computer_Name`, `DNS_Domain_Name`, `DNS_Computer_Name` and "
                    "`Product_Version` from the Type-2 message.",
                    f"Optionally reproduce by hand: `nc {svc.ip} {svc.port}`, then send "
                    "`AUTH NTLM` followed by a base64 NTLMSSP Type-1 token, and note the server "
                    "returns a base64 Type-2 challenge.",
                    "Base64-decode the returned challenge and confirm the internal AD domain, "
                    "FQDN, and OS build are present in the AV_PAIR target-info block.",
                    "Record the disclosed domain and host names for correlation with other "
                    "services during network mapping.",
                ],
                impact=(
                    "The disclosed NetBIOS/DNS domain, hostname, and OS build let an attacker "
                    "fingerprint the Active Directory environment and the host's patch level "
                    "without touching a single credential, sharpening target selection and exploit "
                    "choice. The AD domain name is directly reusable when building `DOMAIN\\user` "
                    "password-spray lists and NTLM-relay chains against SMB, LDAP, and other mail "
                    "connectors. The naming and version data also lends credibility to "
                    "spear-phishing against the organisation. Aggregated across many hosts, this "
                    "passive leakage yields a de-facto map of the internal domain and its member "
                    "servers."),
                remediation=(
                    "Where NTLM is not operationally required for the mail service, disable the "
                    "`AUTH NTLM` mechanism entirely and rely on TLS-wrapped SASL (offer only "
                    "`AUTH PLAIN`/`LOGIN` inside STLS or implicit TLS). If NTLM must remain for "
                    "legacy Outlook/Exchange clients, front the service so anonymous negotiation "
                    "cannot leak topology and, at the domain level, drive NTLM usage down in "
                    "favour of Kerberos. Restrict the internal DNS/NetBIOS identity the connector "
                    "advertises, segment the mail host away from untrusted VLANs, and monitor for "
                    "anonymous NTLM negotiations as a reconnaissance indicator."),
                evidence=self.grab(out, "pop3-ntlm-info"),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://nmap.org/nsedoc/scripts/pop3-ntlm-info.html",
                    "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/",
                ],
            ))

        # 3) USER-command user enumeration (only when unencrypted) -----------
        if svc.port == 110 and caps_ran and not re.search(r"\bSTLS\b", out, re.I) \
                and re.search(r"pop3-capabilities:[^\n]*\bUSER\b", out, re.I):
            findings.append(self.finding(
                svc,
                title="POP3 USER Command Enables Username Enumeration",
                description=(
                    "The server advertises the `USER` capability on the cleartext port and "
                    "processes the two-stage `USER`/`PASS` login before any TLS upgrade. Under "
                    "RFC 1939's USER/PASS scheme many daemons distinguish an unknown mailbox from "
                    "a known mailbox with a wrong password, returning different `-ERR` text (for "
                    "example `-ERR never heard of mailbox` versus `-ERR authentication failed`) or "
                    "a measurably different response time because a real account triggers a "
                    "password-hash comparison while a missing one short-circuits. That observable "
                    "discrepancy is an authentication oracle: an unauthenticated attacker can "
                    "submit candidate usernames and classify each as valid or invalid without ever "
                    "guessing a password. Because the exchange is unencrypted and unthrottled "
                    "here, enumeration can be scripted at speed straight against port 110. Valid "
                    "mailbox names typically equal the organisation's `firstname.lastname` or SAM "
                    "account convention, so the harvested list doubles as a directory of live "
                    "domain usernames."),
                cwe="CWE-204: Observable Response Discrepancy",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the `USER` mechanism is offered in cleartext: `nmap -p {svc.port} "
                    f"--script pop3-capabilities {svc.ip}` and verify `USER` appears while `STLS` "
                    "does not.",
                    f"Open a session: `nc {svc.ip} {svc.port}`.",
                    "Submit a username you believe is valid followed by a deliberately wrong "
                    "password (`USER validuser` then `PASS wrongpass`) and record the exact `-ERR` "
                    "text and how long the response takes.",
                    "Repeat with a username that cannot exist (`USER zzunlikely123` then "
                    "`PASS wrongpass`) and record its `-ERR` text and timing.",
                    "Compare the two: a differing message (e.g. `-ERR never heard of mailbox ...` "
                    "vs `-ERR invalid password`) or a consistent timing gap confirms the "
                    "account-existence oracle.",
                    "Gauge scope by testing a handful of likely `firstname.lastname` names against "
                    "the same oracle and noting how many resolve as valid, without proceeding to "
                    "password guessing.",
                ],
                impact=(
                    "A confirmed username oracle lets an attacker build an accurate roster of "
                    "valid mailbox — and, by extension, domain — account names with no credentials "
                    "and no lockouts triggered. That roster is the input to targeted password "
                    "spraying (a few common passwords across many known-good accounts stays under "
                    "lockout thresholds), to credential-stuffing with breach corpora, and to "
                    "convincing spear-phishing addressed to real internal identities. Combined "
                    "with the cleartext channel on the same port, a valid name plus one sniffed or "
                    "sprayed password yields full mailbox access. At organisational scale the "
                    "enumerated directory materially accelerates the path from anonymous access to "
                    "account takeover."),
                remediation=(
                    "Require STLS/implicit TLS before authentication "
                    "(`disable_plaintext_auth = yes`) so the login stage is never reachable in "
                    "cleartext, and normalise authentication failures so a non-existent mailbox "
                    "and a wrong password return byte-identical responses with comparable timing. "
                    "Apply per-source and per-account rate limiting and temporary lockout on "
                    "repeated failures (e.g. Dovecot `auth_failure_delay`, fail2ban on the POP3 "
                    "log) to make bulk enumeration impractical. Prefer opaque login identifiers "
                    "over predictable `firstname.lastname` where feasible, and alert on high "
                    "volumes of failed `USER`/`PASS` attempts from a single source."),
                evidence=self.grab(out, "pop3-capabilities"),
                references=[
                    "https://cwe.mitre.org/data/definitions/204.html",
                    "https://nmap.org/nsedoc/scripts/pop3-capabilities.html",
                    "https://www.rfc-editor.org/rfc/rfc1939",
                ],
            ))

        # 4) Optional credential testing (opt-in) ----------------------------
        if self.creds_enabled and self.have("hydra"):
            scheme = "pop3s" if svc.port == 995 else "pop3"
            findings += _cred_test(self, svc, scheme, self.cfg("creds_file_pop3"))

        if not findings:
            self.log(f"{svc.ip}:{svc.port} pop3: no issues detected")
        return findings


class IMAPModule(BaseModule):
    name = "imap"
    ports = [143, 993]
    proto = "tcp"
    service_hints = ["imap", "imaps"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; IMAP checks skipped")
            return findings

        out = self.nmap(svc, scripts=IMAP_NSE).out
        caps_ran = "imap-capabilities" in out

        # 1) Cleartext transport on 143 (no STARTTLS offered) ----------------
        if svc.port == 143 and caps_ran and not re.search(r"\bSTARTTLS\b", out, re.I):
            findings.append(self.finding(
                svc,
                title="IMAP Offers No STARTTLS (Cleartext Mailbox Access)",
                description=(
                    "This IMAP4rev1 service (RFC 3501) on port 143 exposes mailbox login over a "
                    "plaintext TCP channel and does not advertise the `STARTTLS` capability, so a "
                    "client has no in-band way to negotiate transport encryption before it "
                    "authenticates. As a result the `LOGIN <user> <pass>` command — or the base64 "
                    "payload of an `AUTHENTICATE PLAIN`/`LOGIN` exchange — and the full body of "
                    "every message fetched with `FETCH`/`UID FETCH` cross the network as "
                    "recoverable cleartext. IMAP is especially damaging when sniffed because the "
                    "protocol keeps the mailbox continuously synchronised, so a captured session "
                    "can expose the entire folder tree, flags, and message content rather than a "
                    "single download. On a switched internal LAN the attacker need not be inline: "
                    "ARP or LLMNR/NBT-NS spoofing, a SPAN/mirror port, a compromised same-VLAN "
                    "host, or a rogue device on an open switchport suffices to record the traffic "
                    "passively. As users almost always reuse their directory password for mail, "
                    "one captured IMAP login commonly unlocks the wider domain identity as well."),
                cwe="CWE-319: Cleartext Transmission of Sensitive Information",
                cvss_score=5.9,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm the port is open and identify the daemon: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Enumerate advertised capabilities: `nmap -p {svc.port} --script imap-capabilities {svc.ip}`.",
                    "Observe that the returned capability list does NOT include `STARTTLS`, which "
                    "confirms no in-band TLS upgrade is offered.",
                    f"Manually verify by connecting: `nc {svc.ip} {svc.port}` and issuing "
                    "`a1 CAPABILITY`; note the untagged `* CAPABILITY` response lists no "
                    "`STARTTLS`.",
                    "Confirm the login is cleartext by observing that an `a2 LOGIN <user> "
                    "<secret>` command is accepted directly on the plaintext channel with no "
                    "encryption negotiated.",
                    f"Gauge exposure safely by capturing your own test authentication on a "
                    f"mirror/host interface: `sudo tcpdump -i any -A 'tcp port {svc.port} and host "
                    f"{svc.ip}'`, then confirm the `LOGIN` credentials appear in plaintext in the "
                    "packet bytes.",
                ],
                impact=(
                    "An attacker with a passive foothold on the broadcast domain can lift the IMAP "
                    "username and password verbatim and, because IMAP keeps mail server-side, "
                    "browse and download the victim's entire mailbox and folder hierarchy at will. "
                    "Harvested mail routinely contains password-reset links, one-time codes, "
                    "invoices, contracts, and embedded credentials that enable takeover of further "
                    "accounts and services. Since the same password is typically the user's Active "
                    "Directory / SSO credential, a single sniffed IMAP login frequently becomes "
                    "authenticated access to file shares, webmail, and VPN. Sustained monitoring "
                    "of the plaintext port compounds this into a growing credential set that "
                    "drives lateral movement."),
                remediation=(
                    "Disable plaintext authentication and require encryption before any credential "
                    "is accepted: on Dovecot set `disable_plaintext_auth = yes` and "
                    "`ssl = required`, install a valid CA-signed certificate, and either enable "
                    "STARTTLS on 143 or, preferably, retire port 143 and offer only implicit-TLS "
                    "IMAPS on 993. Enforce TLS 1.2+ with modern ciphers and disable legacy "
                    "SSLv3/TLS 1.0. As defense in depth, confine mailbox access to management "
                    "VLANs, rotate any credentials that may already have traversed the cleartext "
                    "port, and alert on any authentication arriving on the plaintext listener."),
                evidence=self.grab(out, "imap-capabilities") or out[:400],
                references=[
                    "https://cwe.mitre.org/data/definitions/319.html",
                    "https://nmap.org/nsedoc/scripts/imap-capabilities.html",
                    "https://www.rfc-editor.org/rfc/rfc2595",
                ],
            ))

        # 2) NTLM information disclosure -------------------------------------
        if "imap-ntlm-info" in out and re.search(
                r"NetBIOS_(Domain|Computer)_Name|DNS_(Domain|Computer)_Name|Target_Name", out):
            findings.append(self.finding(
                svc,
                title="IMAP NTLM Authentication Leaks Host and Domain Information",
                description=(
                    "The IMAP service accepts `AUTHENTICATE NTLM` and, when a client sends only "
                    "the NTLMSSP Type-1 (NEGOTIATE) token, replies with an NTLMSSP Type-2 "
                    "(CHALLENGE) message before any credential is supplied. That challenge carries "
                    "a Target Information (AV_PAIR) block populated from the server's "
                    "Windows/Active Directory identity, disclosing the NetBIOS domain and computer "
                    "names, the DNS domain and fully-qualified hostname, and — via the Version "
                    "field — the precise OS build number. The disclosure is completely "
                    "unauthenticated: one anonymous negotiation is enough to extract it. The "
                    "behaviour persists because the connector answers anonymous NTLM to stay "
                    "compatible with SSO mail clients, but that convenience hands internal "
                    "topology to anyone who can reach the port. nmap's `imap-ntlm-info` script "
                    "automates exactly this exchange."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Trigger and parse the NTLM challenge: `nmap -p {svc.port} --script "
                    f"imap-ntlm-info {svc.ip}`.",
                    "Observe the script decoding fields such as `NetBIOS_Domain_Name`, "
                    "`NetBIOS_Computer_Name`, `DNS_Domain_Name`, `DNS_Computer_Name` and "
                    "`Product_Version` from the Type-2 message.",
                    f"Optionally reproduce by hand: `nc {svc.ip} {svc.port}`, then send "
                    "`a1 AUTHENTICATE NTLM` followed by a base64 NTLMSSP Type-1 token, and note "
                    "the server returns a base64 Type-2 challenge.",
                    "Base64-decode the returned challenge and confirm the internal AD domain, "
                    "FQDN, and OS build are present in the AV_PAIR target-info block.",
                    "Record the disclosed domain and host names for correlation with other "
                    "services during network mapping.",
                ],
                impact=(
                    "The disclosed NetBIOS/DNS domain, hostname, and OS build let an attacker "
                    "fingerprint the Active Directory environment and the host's patch level "
                    "without touching a single credential, sharpening target selection and "
                    "exploit choice. The AD domain name is directly reusable when building "
                    "`DOMAIN\\user` password-spray lists and NTLM-relay chains against SMB, LDAP, "
                    "and other mail connectors. The naming and version data also lends credibility "
                    "to spear-phishing against the organisation. Aggregated across many hosts, "
                    "this passive leakage yields a de-facto map of the internal domain and its "
                    "member servers."),
                remediation=(
                    "Where NTLM is not operationally required for the mail service, disable the "
                    "`AUTHENTICATE NTLM` mechanism entirely and rely on TLS-wrapped SASL (offer "
                    "only `AUTH PLAIN`/`LOGIN` inside STARTTLS or implicit TLS). If NTLM must "
                    "remain for legacy Outlook/Exchange clients, front the service so anonymous "
                    "negotiation cannot leak topology and, at the domain level, drive NTLM usage "
                    "down in favour of Kerberos. Restrict the internal DNS/NetBIOS identity the "
                    "connector advertises, segment the mail host away from untrusted VLANs, and "
                    "monitor for anonymous NTLM negotiations as a reconnaissance indicator."),
                evidence=self.grab(out, "imap-ntlm-info"),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://nmap.org/nsedoc/scripts/imap-ntlm-info.html",
                    "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/",
                ],
            ))

        # 3) Optional credential testing (opt-in) ----------------------------
        if self.creds_enabled and self.have("hydra"):
            scheme = "imaps" if svc.port == 993 else "imap"
            findings += _cred_test(self, svc, scheme, self.cfg("creds_file_imap"))

        if not findings:
            self.log(f"{svc.ip}:{svc.port} imap: no issues detected")
        return findings


def _cred_test(mod: BaseModule, svc, scheme: str, wl) -> List[Finding]:
    """Throttled, opt-in default-credential test via hydra (stop on first hit)."""
    if not wl:
        return []
    mod.log(f"{svc.ip}:{svc.port} running throttled {scheme.upper()} credential test")
    r = mod.sh(["hydra", "-C", wl, "-t", "4", "-w", "5", "-f",
                "-o", "-", f"{scheme}://{svc.ip}:{svc.port}"], timeout=600)
    hits = re.findall(r"login:\s*(\S+)\s+password:\s*(\S+)", r.out)
    if not hits:
        return []
    creds = ", ".join(f"{u}:{p}" for u, p in hits)
    proto_name = "POP3" if scheme.startswith("pop3") else "IMAP"
    return [mod.finding(
        svc,
        title=f"{proto_name} Weak / Default Mailbox Credentials",
        description=(f"A throttled authentication test against this mailbox service succeeded "
                     f"using a small list of default, vendor, and commonly reused credentials, "
                     f"recovering working login/password pairs: {creds}. This confirms at least "
                     f"one account accepts a weak or well-known secret with no lockout preventing "
                     f"the guess, so the password provides no meaningful barrier to an attacker "
                     f"who can reach the port. Mail services are a prime target for this because "
                     f"mailbox passwords are frequently set once and never rotated, shared "
                     f"service/monitoring accounts are left on vendor defaults, and the login "
                     f"endpoint is reachable network-wide. Critically, the recovered secret is "
                     f"very often the user's directory credential as well, so its value extends "
                     f"far beyond email."),
        cwe="CWE-521: Weak Password Requirements",
        cvss_score=8.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        steps=[
            f"Run a throttled, opt-in credential test that stops on the first hit: "
            f"`hydra -C {wl} -t 4 -w 5 -f {scheme}://{svc.ip}:{svc.port}`.",
            "Observe hydra reporting one or more valid `login:`/`password:` pairs in its output, "
            "confirming the service accepted a known-weak secret.",
            f"Verify manually by authenticating with a recovered pair: `nc {svc.ip} {svc.port}` "
            f"and complete the {scheme} login, confirming the server returns a success response.",
            "Confirm no lockout intervened by noting the guesses ran to completion without the "
            "account being disabled.",
            "Assess credential reuse by checking, without intrusive actions, whether the same "
            "pair is valid on related services such as webmail, VPN, or the directory identity.",
        ],
        impact=("Valid credentials give an attacker direct authenticated access to the mailbox "
                "and its complete message history, enabling silent theft of correspondence, "
                "invoices, and sensitive attachments. From inside the account the attacker can "
                "intercept and trigger password resets for other systems — the mailbox is the "
                "recovery channel — read one-time codes, and send convincing phishing from a "
                "trusted internal sender to escalate laterally. Because mailbox passwords are so "
                "commonly the user's Active Directory / SSO password, the same pair frequently "
                "unlocks file shares, VPN, and other domain services, turning one weak mailbox "
                "into a broader network foothold. Weak or default credentials on a shared service "
                "mailbox are especially dangerous, as such accounts often carry elevated "
                "automation privileges."),
        remediation=("Reset the recovered accounts immediately and enforce strong, unique "
                     "passphrases through a password policy (minimum length, passphrase or "
                     "complexity rules, and screening against known-breached password lists). "
                     "Remove or disable all default and vendor mailbox accounts, and require MFA "
                     "for mail access wherever the platform supports it. Add account lockout or "
                     "progressive delays on repeated failures (e.g. fail2ban on the mail log) with "
                     "centralised alerting on authentication anomalies, and prohibit reuse of "
                     "directory passwords for standalone service mailboxes."),
        evidence=creds,
        references=[
            "https://cwe.mitre.org/data/definitions/521.html",
            "https://pages.nist.gov/800-63-3/sp800-63b.html",
        ],
    )]
