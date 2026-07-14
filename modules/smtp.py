"""SMTP (25, 465, 587) service checks."""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule

NSE = ("smtp-commands,smtp-open-relay,smtp-enum-users,smtp-ntlm-info,"
       "smtp-vuln-cve2010-4344,smtp-vuln-cve2011-1720,smtp-vuln-cve2011-1764,ssl-cert")


class SMTPModule(BaseModule):
    name = "smtp"
    ports = [25, 465, 587]
    proto = "tcp"
    service_hints = ["smtp", "smtps"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; SMTP checks skipped")
            return findings

        r = self.nmap(svc, scripts=NSE)
        out = r.out

        # 1) Open relay ------------------------------------------------------
        if re.search(r"smtp-open-relay.*Server is an open relay", out, re.I | re.S) or \
                re.search(r"Server is an open relay \((\d+)/\d+ tests\)", out):
            findings.append(self.finding(
                svc,
                title="SMTP Open Mail Relay",
                description=("An open mail relay is an MTA that accepts a message and forwards it "
                             "onward when neither the envelope sender's domain nor the recipient's "
                             "domain is local to the server, and does so for unauthenticated "
                             "clients. Relaying is meant to be gated by policy such as Postfix "
                             "`smtpd_relay_restrictions`/`mynetworks`, Exim's `relay_from_hosts` "
                             "hostlist, or an Exchange receive connector's scoping; here that policy "
                             "is too permissive, so any client that can reach the port may issue "
                             "`MAIL FROM:<attacker@external>` followed by `RCPT TO:<victim@other-"
                             "external>` and the server queues and delivers it. Because the mail "
                             "leaves the organisation's own IP address and hostname it inherits the "
                             "domain's sending reputation and frequently passes recipient SPF/PTR "
                             "checks that would flag a random host. On an internal network every "
                             "workstation and server can reach this service, so any foothold or a "
                             "malicious insider turns the MTA into an anonymous, trusted-source mail "
                             "cannon. Attackers use it for bulk spam and, more damagingly, for "
                             "internal spear-phishing and business-email-compromise messages that "
                             "appear to originate from the company's real mail system."),
                cwe="CWE-269: Improper Privilege Management (Mail Relay Misconfiguration)",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                steps=[
                    f"Run: `nmap -p {svc.port} --script smtp-open-relay {svc.ip}`.",
                    "Observe the script report `Server is an open relay (N/16 tests)`, confirming "
                    "the MTA forwarded mail for external sender/recipient pairs it should reject.",
                    f"Manually verify: `telnet {svc.ip} {svc.port}` then issue `HELO x`, "
                    "`MAIL FROM:<a@external.com>`, `RCPT TO:<b@other-external.com>` and observe "
                    "both accepted with a 250 response.",
                    "Confirm no authentication was required by noting the `250` acceptance came "
                    "back without any `AUTH LOGIN`/`AUTH PLAIN` exchange, proving the relay is open "
                    "to anonymous clients.",
                    "Gauge blast radius from the reported `tests` ratio: `16/16` means the server "
                    "relays for essentially any address shape, while a partial ratio means only "
                    "certain forms slip through — stop once the envelope is accepted and do not "
                    "issue `DATA` to send an actual message.",
                ],
                impact="The relay becomes a durable, reputation-backed platform for outbound abuse: "
                       "spammers and phishers route mail through it so their messages carry the "
                       "organisation's IP address, PTR record, and often a passing SPF alignment, "
                       "sharply improving delivery. The higher-value abuse is internal — an attacker "
                       "can spoof `finance@company.com` or a named executive to staff, suppliers, or "
                       "the finance team to drive invoice-fraud and wire-transfer (BEC) losses, or "
                       "to seed credential-harvesting links that recipients trust because the mail "
                       "genuinely came from corporate infrastructure. Sustained abuse gets the "
                       "sending IP and domain listed on Spamhaus/SBL and similar RBLs, after which "
                       "legitimate business email begins bouncing organisation-wide. Delisting, "
                       "reputation repair, and incident response are slow and visible to customers "
                       "and partners.",
                remediation="Deny relaying by default and permit it only for explicitly trusted "
                            "sources. On Postfix set `smtpd_relay_restrictions = permit_mynetworks, "
                            "permit_sasl_authenticated, reject_unauth_destination` and tighten "
                            "`mynetworks` to the specific management/loopback ranges that need it "
                            "rather than a broad subnet; on Exim ensure the relay ACL does not "
                            "`accept` unauthenticated hosts outside `relay_from_hosts`; on Exchange "
                            "scope receive connectors so anonymous relay is disabled. Require and "
                            "enforce SMTP AUTH over TLS on the submission service (587) for any "
                            "client that legitimately needs to send outbound mail, and never permit "
                            "AUTH on a cleartext channel. Publish a strict SPF record, enable DKIM "
                            "signing, and move DMARC to `p=reject` so spoofed mail that does escape "
                            "is rejected downstream, and alert on sudden spikes in queued/outbound "
                            "volume as a detection control.",
                evidence=self.grab(out, "open-relay"),
                references=["https://nmap.org/nsedoc/scripts/smtp-open-relay.html",
                            "http://www.postfix.org/SMTPD_ACCESS_README.html"],
            ))

        # 2) User enumeration (VRFY/EXPN/RCPT) ------------------------------
        if re.search(r"smtp-enum-users", out) and re.search(r"(VRFY|EXPN).*(exists|found|:)", out, re.I) \
                or re.search(r"\bVRFY\b", out) and "250" in out:
            findings.append(self.finding(
                svc,
                title="SMTP User Enumeration via VRFY/EXPN/RCPT",
                description=("SMTP exposes several commands that reveal whether a local mailbox "
                             "exists: `VRFY` asks the server to confirm a username, `EXPN` expands "
                             "a mailing list to its members, and `RCPT TO` can be probed inside an "
                             "envelope so valid recipients are accepted while invalid ones are "
                             "rejected. This server answers those queries differentially — a "
                             "`250`/`252` (or an expanded address) for a real account versus a "
                             "`550`/`551` for a non-existent one — which turns the mail service into "
                             "an account oracle. The weakness is inherent to the RFC 5321 command "
                             "set whenever `VRFY`/`EXPN` are left enabled or the recipient-validation "
                             "path leaks existence through status codes, timing, or message text. "
                             "Because mailbox names typically map directly to corporate usernames "
                             "and email addresses, an attacker can convert a wordlist of employee "
                             "names into a verified list of live accounts without ever "
                             "authenticating. That verified list is the raw material for targeted "
                             "password spraying, credential stuffing, and phishing."),
                cwe="CWE-204: Observable Response Discrepancy",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Connect: `telnet {svc.ip} {svc.port}` and send `HELO x`.",
                    "Issue `VRFY root` and `VRFY nonexistentuser`.",
                    "Observe distinct responses (e.g. `250`/`252` for a valid mailbox vs `550` for "
                    "an invalid one), which confirms the server leaks account existence.",
                    f"Automate: `smtp-user-enum -M VRFY -U users.txt -t {svc.ip}`.",
                    "If `VRFY`/`EXPN` are disabled, retry the oracle through the envelope: "
                    "`MAIL FROM:<test@x>` then `RCPT TO:<known.user>` versus `RCPT TO:<random.user>`, "
                    "comparing the accept/reject codes, and abort before `DATA` so no mail is sent.",
                    "Gauge blast radius by counting how many names from a small representative "
                    "sample resolve as valid — a high hit rate against common `first.last` patterns "
                    "confirms the whole employee directory is enumerable.",
                ],
                impact="A confirmed list of valid usernames/email addresses removes the guesswork "
                       "from every account-focused attack that follows. Attackers feed the verified "
                       "names into low-and-slow password spraying (one common password across many "
                       "accounts to avoid lockout) against this MTA's AUTH, OWA/Exchange, VPN, or "
                       "any SSO portal that shares the same directory, and the enumeration itself "
                       "confirms which identities are worth targeting. The same list drives highly "
                       "credible spear-phishing and BEC because the attacker now knows real "
                       "addresses and the naming convention. At scale, enumerating the full staff "
                       "directory also leaks organisational structure and hands an adversary a "
                       "ready-made target set for social engineering.",
                remediation="Disable the verification commands — on Postfix set "
                            "`disable_vrfy_command = yes` and ensure `EXPN` and mailing-list "
                            "expansion are not exposed to untrusted clients. Normalise recipient "
                            "handling so the server returns an identical response for valid and "
                            "invalid mailboxes (defer rejection to post-queue, or use a uniform "
                            "temporary-reject strategy) and equalise response timing to close the "
                            "differential-timing side channel. Require SMTP AUTH before accepting "
                            "`RCPT TO` on the submission service so anonymous probing is impossible, "
                            "and rate-limit plus alert on hosts issuing large numbers of "
                            "`VRFY`/`RCPT` commands or generating a high volume of `550` responses. "
                            "On directory-backed mail systems (Exchange/Microsoft 365) enable "
                            "recipient filtering and tarpitting so non-existent recipients cannot be "
                            "distinguished.",
                evidence=self.grab(out, "smtp-enum-users") or self.grab(out, "VRFY"),
                references=["https://cwe.mitre.org/data/definitions/204.html",
                            "https://www.rfc-editor.org/rfc/rfc5321#section-3.5"],
            ))

        # 3) No STARTTLS / cleartext ----------------------------------------
        if svc.port in (25, 587) and "STARTTLS" not in out.upper():
            findings.append(self.finding(
                svc,
                title="SMTP Does Not Offer STARTTLS (Cleartext Mail Transport)",
                description=("This SMTP endpoint does not advertise `STARTTLS` in its `EHLO` "
                             "capability list, so the session runs entirely over a plaintext TCP "
                             "channel with no way to negotiate transport encryption. Everything "
                             "exchanged — the banner, the envelope `MAIL FROM`/`RCPT TO` addresses, "
                             "the full message headers and body, and critically any "
                             "`AUTH LOGIN`/`AUTH PLAIN` credentials, which are only base64-encoded "
                             "rather than encrypted — traverses the wire in the clear. STARTTLS "
                             "(RFC 3207) is the standard opportunistic-encryption upgrade for SMTP; "
                             "without it there is no confidentiality for relay traffic on port 25 "
                             "and, on submission port 587, no protection for the username and "
                             "password a client sends to authenticate. On a switched internal LAN "
                             "an attacker need not sit inline — ARP spoofing, LLMNR/NBT-NS "
                             "poisoning, a SPAN/mirror port, a rogue switchport device, or any "
                             "already-compromised host on the same VLAN is enough to passively "
                             "capture the session. Base64 `AUTH` credentials recovered this way "
                             "decode instantly to a usable username and password."),
                cwe="CWE-319: Cleartext Transmission of Sensitive Information",
                cvss_score=5.9,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Connect: `openssl s_client -starttls smtp -connect {svc.ip}:{svc.port}` "
                    "and observe it fail (the server does not accept the STARTTLS upgrade), or",
                    f"`telnet {svc.ip} {svc.port}` then `EHLO x` and observe STARTTLS is absent "
                    "from the capability list.",
                    "Confirm credential exposure by noting the server still advertises "
                    "`AUTH LOGIN`/`AUTH PLAIN` (or accepts `AUTH`) over the unencrypted channel, "
                    "meaning clients submit base64 credentials with no TLS wrapper.",
                    f"Verify by capture: from a host positioned to see the traffic run "
                    f"`tcpdump -A -i <iface> host {svc.ip} and port {svc.port}` during a legitimate "
                    "client session and observe envelope addresses and message text as readable "
                    "ASCII, and any `AUTH` line as base64 that decodes with `base64 -d`.",
                    "Gauge blast radius from the port role: plaintext AUTH on 587 exposes reusable "
                    "login credentials, while plaintext on 25 mainly exposes message contents and "
                    "internal routing — both with no encryption fallback available.",
                ],
                impact="A network-positioned attacker on the internal LAN can transparently harvest "
                       "everything this service carries. On the submission port that means "
                       "capturing valid mailbox credentials in near-real time — base64 `AUTH` blobs "
                       "decode to plaintext username/password — which typically unlock not just "
                       "mail but, through credential reuse, the user's domain account, VPN, and SSO. "
                       "On relay traffic it means reading confidential business correspondence, "
                       "internal recipient lists, and message contents, and it enables active "
                       "tampering, since an inline attacker can strip or alter mail that is neither "
                       "authenticated nor encrypted. Harvested mail credentials are a common "
                       "springboard for internal phishing from a real inbox and for lateral "
                       "movement deeper into the environment.",
                remediation="Provision a valid TLS certificate and enable `STARTTLS` on every SMTP "
                            "listener; on Postfix set `smtpd_tls_security_level = may` for "
                            "opportunistic encryption on port 25 and, on the submission service, "
                            "`smtpd_tls_security_level = encrypt` plus `smtpd_tls_auth_only = yes` "
                            "so `AUTH` is refused until TLS is established. Route all authenticated "
                            "clients through a dedicated submission listener on 587 (or implicit TLS "
                            "on 465) and disable plaintext AUTH entirely. Restrict the server to "
                            "modern TLS (1.2/1.3, disabling SSLv3/TLS 1.0/1.1 and weak ciphers), and "
                            "consider MTA-STS and DANE/TLSA to prevent downgrade/stripping of "
                            "STARTTLS between mail servers. Monitor for and reject clients that "
                            "attempt `AUTH` before `STARTTLS`.",
                evidence=self.grab(out, "smtp-commands") or out[:400],
                references=["https://cwe.mitre.org/data/definitions/319.html",
                            "https://www.rfc-editor.org/rfc/rfc3207"],
            ))

        # 4) Known SMTP CVEs flagged by NSE ---------------------------------
        for cve, score in (("cve2010-4344", 9.8), ("cve2011-1720", 5.0), ("cve2011-1764", 5.0)):
            if re.search(rf"smtp-vuln-{cve}.*VULNERABLE", out, re.I | re.S):
                findings.append(self.finding(
                    svc,
                    title=f"SMTP Server Vulnerable ({cve.upper().replace('CVE', 'CVE-')})",
                    description=f"Nmap's vulnerability script `smtp-vuln-{cve}` fingerprinted this "
                                "MTA's version and behaviour and reports it as VULNERABLE to a "
                                "publicly documented flaw in the mail server's handling of untrusted "
                                "input. This family of Exim/Postfix SMTP CVEs stems from "
                                "memory-safety and input-validation defects in code paths that parse "
                                "attacker-influenced data — Exim's `string_format()` heap overflow "
                                "(CVE-2010-4344), a format-string bug in Exim's DKIM processing "
                                "(CVE-2011-1764), and a heap memory-corruption issue in the Cyrus "
                                "SASL glue used by Postfix (CVE-2011-1720) — reachable by a remote, "
                                "often unauthenticated, SMTP client. Because the MTA is "
                                "network-reachable and processes hostile input by design (banners, "
                                "headers, DKIM, SASL), a matching version exposes the host directly. "
                                "Depending on the specific CVE the consequence ranges from a "
                                "crash/denial of service of the mail service to full remote code "
                                "execution as the mail daemon, and the presence of an unpatched, "
                                "years-old CVE strongly signals an end-of-life, unmaintained MTA "
                                "build.",
                    cwe="CWE-787: Out-of-bounds Write" if score > 8 else "CWE-20: Improper Input Validation",
                    cvss_score=score,
                    cvss_vector=("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if score > 8
                                 else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"),
                    steps=[f"Run: `nmap -p {svc.port} --script smtp-vuln-{cve} {svc.ip}`.",
                           "Observe the state reported as VULNERABLE, indicating the running MTA "
                           "matches the advisory's affected version/behaviour.",
                           f"Independently confirm the software and version: `nmap -sV -p "
                           f"{svc.port} {svc.ip}` (or `telnet {svc.ip} {svc.port}` and read the "
                           "SMTP `220` banner), and check the reported MTA build against the "
                           "advisory's affected range.",
                           "Cross-reference the exact build against the vendor advisory and a CVE "
                           "database to confirm the version falls inside the vulnerable range and "
                           "lacks the fixed patch level, rather than relying on the NSE result "
                           "alone.",
                           "Assess blast radius from the daemon's privileges and role — an MTA "
                           "running as a dedicated low-privilege user limits an RCE, whereas one "
                           "running as root or handling all inbound corporate mail is a critical "
                           "single point of compromise; do not send any exploit payload, as version "
                           "confirmation is sufficient proof."],
                    impact="For the remote-code-execution members of this set (notably CVE-2010-4344 "
                           "in Exim) a single crafted SMTP interaction can give an attacker code "
                           "execution as the mail daemon, and where that daemon runs with elevated "
                           "privileges it leads to full compromise of the mail server — a "
                           "high-value host that stores or transits the organisation's entire email "
                           "flow, credentials, and address books. From there an attacker can read "
                           "and manipulate all mail, harvest credentials, pivot to internal systems "
                           "the mail server trusts, and establish persistence. The denial-of-service "
                           "members (e.g. CVE-2011-1720) let an unauthenticated attacker crash the "
                           "MTA and disrupt inbound and outbound business email. In every case an "
                           "unpatched, long-known CVE indicates a neglected build that almost "
                           "certainly carries additional un-remediated vulnerabilities.",
                    remediation="Patch the affected MTA to a current, vendor-supported release that "
                                "fixes this CVE, and put the mail server on a recurring patch "
                                "cadence so it no longer runs end-of-life software. If immediate "
                                "patching is not possible, apply the vendor's documented mitigation "
                                "for the specific advisory (for the Exim `string_format`/DKIM flaws "
                                "upgrade past the fixed Exim 4.70/4.76 builds; for the Postfix Cyrus "
                                "SASL issue update the SASL library and Postfix package). Run the "
                                "MTA under a dedicated, unprivileged service account with least "
                                "privilege, and firewall/segment the host so only networks that must "
                                "send mail can reach the SMTP ports. Subscribe to the vendor's "
                                "security advisories and add version-based checks to routine "
                                "vulnerability scanning so unpatched regressions are caught quickly.",
                    evidence=self.grab(out, cve),
                    references=[f"https://nvd.nist.gov/vuln/detail/{cve.upper().replace('CVE', 'CVE-')}",
                                "https://www.exim.org/static/doc/security/"],
                ))

        if not findings:
            self.log(f"{svc.ip}:{svc.port} SMTP: no issues detected")
        return findings
