"""Kerberos (88) KDC / Active Directory service checks.

Enumeration-first and validation-only. This module identifies the KDC and the
Active Directory realm, and — only when explicitly opted in via configuration
and the relevant tooling — validates Kerberos username enumeration and the
presence of AS-REP roastable accounts (pre-authentication disabled).

Safety: it never sprays or guesses passwords, and it never cracks any AS-REP
hash it observes. Active checks are gated behind a configured user list
(`kerberos_userlist`) and the presence of the specialist tool (kerbrute /
impacket GetNPUsers); everything else is passive KDC/realm identification.
"""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule


class KerberosModule(BaseModule):
    name = "kerberos"
    ports = [88]
    proto = "tcp"
    service_hints = ["kerberos", "kerberos-sec", "kpasswd"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; Kerberos checks skipped")
            return findings

        loc = f"{svc.ip}:{svc.port}"
        realm = self._realm(svc)
        userlist = self.cfg("kerberos_userlist")

        # -- KDC/realm identification (best-effort NSE) ----------------------
        # krb5-enum-users needs a realm; only feed it one when a realm is known,
        # otherwise fall back to a plain -sV banner grab to confirm the KDC.
        scripts = "banner"
        script_args = None
        if realm:
            scripts = "krb5-enum-users,banner"
            script_args = f"krb5-enum-users.realm='{realm}'"
        out = self.nmap(svc, scripts=scripts, script_args=script_args).out

        is_kdc = bool(re.search(r"kerberos|krb5|Microsoft Windows Kerberos|\bKDC\b",
                                out, re.I) or svc.name and "kerberos" in svc.name.lower())

        # 1) KDC / AD realm disclosure --------------------------------------
        if is_kdc:
            # Try to recover a realm string from the NSE output if config lacked one.
            if not realm:
                m = re.search(r"@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", out)
                if m:
                    realm = m.group(1)
            realm_txt = realm.upper() if realm else "<unknown - derive from LDAP/DNS>"
            findings.append(self.finding(
                svc,
                title="Kerberos KDC Exposed (Active Directory Domain Controller / Realm Disclosure)",
                description=(
                    "Kerberos on TCP 88 is the authentication core of Active Directory: every "
                    "domain-joined workstation, server, and service obtains tickets from the Key "
                    "Distribution Center (KDC), which runs on a Domain Controller. The mere "
                    "presence of a listening KDC, together with the realm name embedded in its "
                    "AS-REQ error responses and the Kerberos timestamp it echoes, confirms this "
                    "host as a DC and discloses two high-value pieces of intelligence: the Active "
                    "Directory realm (the uppercase DNS domain name) and the KDC's system clock. "
                    "None of this requires credentials, because the pre-authentication handshake is "
                    "reachable anonymously and the KDC reveals the realm and clock before any "
                    "password is presented. The clock disclosure additionally lets an attacker "
                    "align tooling to the KDC's time, since Kerberos rejects tickets outside a "
                    "default five-minute skew. Kerberos is designed to expose these details to "
                    "legitimate clients, but on a flat or untrusted internal segment it hands an "
                    "unauthenticated attacker the precise realm string and DC address that seed "
                    "every follow-on attack: username enumeration, AS-REP roasting, Kerberoasting, "
                    "and pre-authentication password spraying against the domain."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the KDC: `nmap -p {svc.port} -sV {svc.ip}` and observe "
                    "`kerberos-sec` / `Microsoft Windows Kerberos` in the service banner, which "
                    "fingerprints the host as an Active Directory Domain Controller.",
                    "Record the `server time` value in the banner - this KDC clock disclosure lets "
                    "an attacker synchronise tooling to within Kerberos's default five-minute skew "
                    "tolerance so that ticket requests are accepted.",
                    f"Derive the realm from the host FQDN, reverse DNS, or the LDAP RootDSE "
                    f"`defaultNamingContext` attribute (realm observed: `{realm_txt}`).",
                    f"Cross-check the realm with NSE: "
                    f"`nmap -p {svc.port} --script krb5-enum-users "
                    f"--script-args krb5-enum-users.realm='{realm_txt}' {svc.ip}` and confirm the "
                    f"KDC accepts the realm without a `KDC_ERR_WRONG_REALM` error.",
                    f"Gauge reachability from your current position: `nc -vz {svc.ip} {svc.port}` "
                    f"should connect, showing anonymous hosts on this segment can reach the KDC.",
                    f"Correlate with adjacent AD services (LDAP 389/636, SMB 445, DNS 53) on "
                    f"`{svc.ip}` to confirm a full Domain Controller rather than a standalone KDC, "
                    f"which raises the value of every follow-on Kerberos attack.",
                ],
                impact=(
                    "This single unauthenticated observation confirms the host is a Domain "
                    "Controller and hands the attacker the AD realm and DC address - the two "
                    "anchors that every subsequent Kerberos attack depends on. From here an "
                    "attacker enumerates valid usernames via KDC pre-auth error differences, "
                    "AS-REP roasts accounts lacking pre-authentication, Kerberoasts service "
                    "accounts to crack their passwords offline, and spray-tests common passwords "
                    "across the enumerated user set - all without ever touching a login prompt. "
                    "Because the KDC is the trust root of the entire domain, any credential these "
                    "techniques yield can be replayed across every domain-joined host, and a "
                    "service or privileged account cracked this way often escalates straight to "
                    "domain-wide compromise. On a flat internal network this turns a minor "
                    "information disclosure into the opening move of a full Active Directory "
                    "takeover."),
                remediation=(
                    "A Domain Controller must expose TCP 88 for the domain to function, so the "
                    "goal is exposure reduction and hardening rather than closing the port. Use "
                    "network segmentation and host-based rules (Windows Defender Firewall "
                    "Connection Security Rules / IPsec) to restrict inbound Kerberos to the VLANs "
                    "and management hosts that legitimately authenticate against this DC, and keep "
                    "DCs off general user and untrusted segments. Enforce Kerberos "
                    "pre-authentication on every account (leave the 'Do not require Kerberos "
                    "preauthentication' UAC flag clear), require AES tickets by disabling RC4 via "
                    "the 'Network security: Configure encryption types allowed for Kerberos' "
                    "policy, and use 25+ character passwords or Group Managed Service Accounts for "
                    "all service principals. Finally, enable Kerberos authentication auditing "
                    "(Event IDs 4768/4769/4771) and alert on high-volume AS-REQ or "
                    "KDC_ERR_C_PRINCIPAL_UNKNOWN bursts from a single source that indicate "
                    "enumeration or roasting."),
                evidence=(self.grab(out, "kerberos", 400) or self.grab(out, "krb5", 400)
                          or out[:400].strip()),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://nmap.org/nsedoc/scripts/krb5-enum-users.html",
                    "https://attack.mitre.org/techniques/T1558/",
                ],
            ))
        else:
            self.log(f"{loc} kerberos: KDC not confirmed on port {svc.port}")

        # 2) Kerberos username enumeration (opt-in: userlist + kerbrute) ------
        if userlist:
            if not realm:
                self.note(svc, "realm not configured (set kerberos_realm/domain); "
                               "username enumeration skipped")
            elif not self.have("kerbrute"):
                self.note(svc, "kerbrute not installed; Kerberos username enumeration skipped")
            else:
                findings += self._userenum(svc, realm, userlist)
        else:
            self.note(svc, "kerberos_userlist not configured; username enumeration and "
                           "AS-REP validation are opt-in and were skipped")

        # 3) AS-REP roasting exposure ----------------------------------------
        # Validate only when a userlist AND impacket GetNPUsers are available;
        # otherwise record a low-confidence note (no active check performed).
        npbin = self._getnpusers_bin()
        if userlist and realm and npbin:
            findings += self._asrep(svc, realm, userlist, npbin)
        else:
            self.note(svc,
                      "AS-REP roasting not validated (low confidence): accounts with Kerberos "
                      "pre-authentication disabled would be offline-crackable. To validate, set "
                      "kerberos_userlist + kerberos_realm and install impacket GetNPUsers.py.")

        if not findings:
            self.log(f"{loc} kerberos: no issues detected")
        return findings

    # -- opt-in username enumeration ---------------------------------------- #
    def _userenum(self, svc, realm, userlist) -> List[Finding]:
        """Throttled, validation-only Kerberos username enumeration via kerbrute.

        kerbrute distinguishes valid from invalid principals by the KDC's
        pre-auth error (KDC_ERR_C_PRINCIPAL_UNKNOWN vs. PREAUTH_REQUIRED) — no
        passwords are guessed or sprayed.
        """
        self.log(f"{svc.ip}:{svc.port} running throttled Kerberos username enumeration")
        r = self.sh(["kerbrute", "userenum", "--dc", svc.ip, "-d", realm,
                     "-t", "4", "--delay", "200", userlist], timeout=600)
        users = sorted(set(re.findall(r"VALID USERNAME:\s*(\S+)", r.out)))
        if not users:
            self.log(f"{svc.ip}:{svc.port} kerberos: no valid usernames returned")
            return []
        sample = ", ".join(users[:10]) + (" ..." if len(users) > 10 else "")
        return [self.finding(
            svc,
            title="Kerberos Username Enumeration",
            description=(
                f"Kerberos username enumeration abuses a fundamental property of the AS-REQ "
                f"exchange: when a client asks the KDC for a ticket-granting ticket, the reply "
                f"differs depending on whether the principal exists. An unknown account draws "
                f"`KDC_ERR_C_PRINCIPAL_UNKNOWN`, whereas a real account with pre-authentication "
                f"enabled draws `KDC_ERR_PREAUTH_REQUIRED` - a distinguishable, credential-free "
                f"oracle that reveals precisely which usernames are valid in the realm. kerbrute "
                f"exploits this by sending one benign AS-REQ per name and reading only the error "
                f"code, so no password is ever guessed and no account-lockout counter is touched, "
                f"which makes the sweep silent, fast, and reliable. {len(users)} valid account "
                f"name(s) were confirmed from the supplied list ({sample}). Being confirmed real "
                f"principals, they become the exact target set for AS-REP roasting, Kerberoasting, "
                f"and password spraying against the domain."),
            cwe="CWE-204: Observable Response Discrepancy",
            cvss_score=5.3,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            steps=[
                f"Confirm the target realm: `{realm.upper()}` (from the host FQDN or the LDAP "
                f"RootDSE `defaultNamingContext`).",
                f"Run the credential-free enumeration against the DC: "
                f"`kerbrute userenum --dc {svc.ip} -d {realm} {userlist}`.",
                "Observe `[+] VALID USERNAME:` lines - each marks an account the KDC answered with "
                "`KDC_ERR_PREAUTH_REQUIRED`, confirming it exists.",
                "Confirm a non-existent name behaves differently: a bogus principal returns "
                "`KDC_ERR_C_PRINCIPAL_UNKNOWN`, proving the response discrepancy is a genuine "
                "enumeration oracle and not a false positive.",
                f"Manually corroborate one hit with impacket: `GetTGT.py {realm}/<validuser>` "
                f"returns `KDC_ERR_PREAUTH_REQUIRED` for a real account versus "
                f"`KDC_ERR_C_PRINCIPAL_UNKNOWN` for an invalid one.",
                "Gauge blast radius by comparing the count of validated names against the input "
                "list size to estimate how much of the directory is discoverable anonymously.",
            ],
            impact=(
                "A validated roster of real domain accounts is the force multiplier behind every "
                "credential attack that follows. It lets an attacker prune invalid names before "
                "password spraying - the key to staying under account-lockout thresholds and "
                "avoiding the noise that would trip detection - and it narrows AS-REP roasting and "
                "Kerberoasting to accounts that actually exist. Combined with the organisation's "
                "likely password patterns (season plus year, company name), even a low-and-slow "
                "spray of two or three passwords across a few hundred confirmed users frequently "
                "yields at least one valid domain credential. Enumerated service and "
                "administrative naming conventions also reveal high-value targets, turning a list "
                "of usernames into a prioritised attack plan against the domain."),
            remediation=(
                "The valid/invalid response discrepancy is inherent to the Kerberos protocol and "
                "cannot be fully eliminated, so remediation centres on exposure reduction, "
                "detection, and blunting the payoff. Restrict which segments can reach TCP 88 so "
                "anonymous hosts cannot query the KDC at will, and enable Kerberos auditing to "
                "alert on a single source generating high volumes of AS-REQ traffic and "
                "`KDC_ERR_C_PRINCIPAL_UNKNOWN` / `KDC_ERR_PREAUTH_REQUIRED` errors (Event IDs "
                "4768/4771). Enforce a strong password policy and a sensible account-lockout "
                "threshold so a validated username list does not translate into an easy spray, "
                "and avoid predictable, enumerable naming conventions for privileged and service "
                "accounts. Where feasible, deploy honeytoken accounts that fire an alert the "
                "moment they appear in enumeration or roasting activity."),
            evidence="\n".join(f"VALID USERNAME: {u}" for u in users[:15]),
            references=[
                "https://cwe.mitre.org/data/definitions/204.html",
                "https://github.com/ropnop/kerbrute",
                "https://attack.mitre.org/techniques/T1087/002/",
            ],
        )]

    # -- opt-in AS-REP roasting exposure ------------------------------------ #
    def _asrep(self, svc, realm, userlist, npbin) -> List[Finding]:
        """Validation-only AS-REP roasting check via impacket GetNPUsers.

        Requests AS-REP for each supplied user with -no-pass; accounts with
        pre-authentication disabled return a `$krb5asrep$` blob. The recovered
        material is NOT cracked here — its mere presence is the finding.
        """
        self.log(f"{svc.ip}:{svc.port} checking for AS-REP roastable accounts (no crack)")
        r = self.sh([npbin, f"{realm}/", "-dc-ip", svc.ip, "-usersfile", userlist,
                     "-no-pass", "-format", "hashcat"], timeout=600)
        out = r.out
        if "$krb5asrep$" not in out:
            self.log(f"{svc.ip}:{svc.port} kerberos: no AS-REP roastable accounts found")
            return []
        accounts = sorted(set(re.findall(r"\$krb5asrep\$\d+\$([^@:\s]+)@", out)))
        who = ", ".join(accounts[:10]) + (" ..." if len(accounts) > 10 else "") if accounts \
            else "one or more accounts"
        # Evidence: prove roastability without dumping full crackable hashes.
        ev = "\n".join(f"$krb5asrep$...  {a}  (pre-auth disabled)" for a in accounts[:10]) \
            or "$krb5asrep$ material returned by the KDC (pre-auth disabled)"
        return [self.finding(
            svc,
            title="AS-REP Roastable Accounts (Kerberos Pre-Authentication Disabled)",
            description=(
                f"AS-REP roasting targets domain accounts carrying the `DONT_REQ_PREAUTH` flag - "
                f"the 'Do not require Kerberos preauthentication' setting in Active Directory. "
                f"Normally the KDC demands pre-authentication: the client must first prove it "
                f"knows the account password by encrypting a current timestamp, which the KDC "
                f"validates before issuing an AS-REP. With pre-authentication disabled the KDC "
                f"skips that check and returns an AS-REP to any anonymous requester, and part of "
                f"that reply is encrypted with a key derived directly from the account's "
                f"password. An attacker captures this `$krb5asrep$` blob with no credentials, no "
                f"interaction with the account owner, and no lockout risk, then cracks it entirely "
                f"offline against a wordlist or by brute force on their own hardware, where rate "
                f"limits and lockouts do not apply. The weaker the account password, the faster "
                f"it falls. Affected account(s): {who}."),
            cwe="CWE-287: Improper Authentication",
            cvss_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            steps=[
                f"Confirm the realm: `{realm.upper()}` (host FQDN / LDAP RootDSE).",
                f"Request AS-REPs without any credentials: "
                f"`GetNPUsers.py {realm}/ -dc-ip {svc.ip} -usersfile {userlist} -no-pass "
                f"-format hashcat`.",
                "Observe `$krb5asrep$` output - every such line is an account whose "
                "pre-authentication is disabled and whose password-derived key material the KDC "
                "just released anonymously.",
                "Where you hold LDAP read access, confirm the flag directly: the account's "
                "`userAccountControl` has the `0x400000` (DONT_REQ_PREAUTH) bit set, corroborating "
                "the roastable state independently of the ticket request.",
                "Gauge blast radius by cross-referencing each returned account against its group "
                "memberships (Domain Admins, service accounts, delegation-enabled principals) to "
                "see whether any roastable account is privileged.",
                "Stop here - the recovered `$krb5asrep$` material is offline-crackable and is NOT "
                "cracked as part of this validation.",
            ],
            impact=(
                "Any host on the network can anonymously harvest AS-REP hashes for these accounts "
                "and crack them offline at billions of guesses per second on commodity GPUs, with "
                "no lockout to slow the attack and no log entry on the target beyond the initial "
                "ticket request. A single cracked password yields valid, interactive domain "
                "credentials that authenticate to every resource the account can reach. Accounts "
                "left with pre-authentication disabled are disproportionately legacy service "
                "accounts, appliances, and shared identities - precisely the accounts that tend "
                "to carry weak, non-expiring passwords and elevated or service-tier privileges. "
                "If any affected principal belongs to a privileged group, holds delegation "
                "rights, or shares its password with an administrative account, cracking it is a "
                "direct and often rapid path to full Active Directory compromise."),
            remediation=(
                "Enable Kerberos pre-authentication on every affected account by clearing the 'Do "
                "not require Kerberos preauthentication' flag (remove the `0x400000` "
                "DONT_REQ_PREAUTH bit from `userAccountControl`); this is the definitive fix and "
                "is safe for virtually all modern clients. Audit the whole directory for the flag "
                "with a query such as `Get-ADUser -Filter 'userAccountControl -band 4194304' "
                "-Properties userAccountControl` and remediate every result, not just those "
                "surfaced by this test. Where a specific legacy integration genuinely cannot use "
                "pre-authentication, compensate with a 25+ character random password or migrate "
                "the identity to a Group Managed Service Account (gMSA) so any harvested hash is "
                "computationally infeasible to crack, and force AES-only encryption to remove the "
                "weaker RC4 hash. Finally, monitor for AS-REQ messages that lack pre-authentication "
                "(Event ID 4768 with pre-auth type 0) and alert on them as likely roasting "
                "activity."),
            evidence=ev,
            references=[
                "https://cwe.mitre.org/data/definitions/287.html",
                "https://www.thehacker.recipes/a-d/movement/kerberos/asreproast",
                "https://attack.mitre.org/techniques/T1558/004/",
            ],
        )]

    # -- helpers ------------------------------------------------------------ #
    def _realm(self, svc) -> str:
        """Resolve the Kerberos realm from config, else derive from the FQDN."""
        r = (self.cfg("kerberos_realm") or self.cfg("kerberos_domain")
             or self.cfg("domain"))
        if r:
            return str(r).strip().strip(".")
        hn = (getattr(svc, "hostname", "") or "").strip().strip(".")
        if hn and "." in hn:
            return hn.split(".", 1)[1]
        return ""

    def _getnpusers_bin(self) -> str:
        for b in ("GetNPUsers.py", "impacket-GetNPUsers"):
            if self.have(b):
                return b
        return ""
