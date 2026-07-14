"""LDAP (389, 636, 3268, 3269) service checks."""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule


class LDAPModule(BaseModule):
    name = "ldap"
    ports = [389, 636, 3268, 3269]
    proto = "tcp"
    service_hints = ["ldap", "ldapssl", "globalcatLDAP"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        out = ""
        if self.have("nmap"):
            out = self.nmap(svc, scripts="ldap-rootdse,ldap-search",
                            script_args="ldap.maxObjects=20").out

        # Direct anonymous bind attempt via ldapsearch (most reliable).
        ldapsearch_out = ""
        base = ""
        if self.have("ldapsearch"):
            proto = "ldaps" if svc.port in (636, 3269) else "ldap"
            rd = self.sh(["ldapsearch", "-x", "-H", f"{proto}://{svc.ip}:{svc.port}",
                          "-s", "base", "-b", "", "namingContexts"], timeout=60)
            ldapsearch_out = rd.out
            m = re.search(r"namingContexts:\s*(.+)", ldapsearch_out)
            if m:
                base = m.group(1).strip()
            if base:
                rq = self.sh(["ldapsearch", "-x", "-H", f"{proto}://{svc.ip}:{svc.port}",
                              "-b", base, "-s", "sub", "-z", "20",
                              "(objectClass=*)"], timeout=90)
                ldapsearch_out += "\n" + rq.out

        combined = out + "\n" + ldapsearch_out

        # An anonymous bind is confirmed when the server returned directory data
        # (naming contexts or DN entries) and did not reject the bind.
        bind_rejected = bool(re.search(r"ldap_bind:.*(error|denied|Invalid|inappropriate)",
                                       ldapsearch_out, re.I))
        got_data = bool(re.search(r"namingContexts:", combined) or
                        re.search(r"rootDomainNamingContext", combined, re.I) or
                        re.search(r"^\s*dn:\s+\S", ldapsearch_out, re.M))
        if got_data and not bind_rejected:
            has_objects = bool(re.search(r"^\s*dn:\s+\S", ldapsearch_out, re.M))
            findings.append(self.finding(
                svc,
                title="LDAP Anonymous Bind Permitted",
                description=("This directory service honours an anonymous LDAP bind: an unauthenticated "
                             "simple bind (RFC 4511) carrying an empty bind DN and empty password, or a "
                             "SASL ANONYMOUS bind, is accepted and the server then answers search requests "
                             "with no credential presented. Every LDAP server exposes an unauthenticated "
                             "RootDSE, but here the anonymous session goes further and returns directory "
                             "content itself. An unauthenticated attacker reachable on the network can read "
                             "the naming contexts that map out the directory tree "
                             + ("and walk that tree to enumerate its objects — user, group, computer, and "
                                "service accounts — together with their attributes." if has_objects else
                                "and the server's operational metadata such as supported controls, SASL "
                                "mechanisms, and forest and domain functional levels.")
                             + " In Active Directory this behaviour is governed by the seventh character of "
                               "the dsHeuristics attribute and by membership of the Pre-Windows 2000 "
                               "Compatible Access group, and once object data is readable it becomes a "
                               "high-value, credential-free reconnaissance channel exposing sAMAccountName "
                               "values, servicePrincipalName entries, userAccountControl flags, group "
                               "memberships, and description fields that frequently leak passwords."),
                cwe="CWE-287: Improper Authentication",
                cvss_score=7.5 if has_objects else 5.3,
                cvss_vector=("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" if has_objects
                             else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                steps=[
                    f"Confirm the service is LDAP/Global Catalog and reachable by connecting to "
                    f"`{svc.ip}:{svc.port}` (389/3268 plaintext, 636/3269 LDAPS).",
                    f"Query the RootDSE with no credentials: "
                    f"`ldapsearch -x -H ldap://{svc.ip}:{svc.port} -s base -b '' namingContexts` "
                    f"(use `ldaps://` for 636/3269).",
                    "Observe `namingContexts:` and related RootDSE attributes returned in the response, "
                    "confirming the anonymous bind succeeded; a rejected bind would instead return "
                    "`ldap_bind: Invalid credentials` or `inappropriate authentication`.",
                    f"Read the domain base with an anonymous subtree search: "
                    f"`ldapsearch -x -H ldap://{svc.ip}:{svc.port} "
                    f"-b '{base or '<baseDN>'}' -s sub '(objectClass=*)'` and observe `dn:` entries "
                    f"for user, group, and computer objects.",
                    f"Verify the exposure is object-level (not just RootDSE) by targeting accounts: "
                    f"`ldapsearch -x -H ldap://{svc.ip}:{svc.port} -b '{base or '<baseDN>'}' "
                    f"'(objectClass=user)' sAMAccountName servicePrincipalName userAccountControl` and "
                    f"observe account names returned without authentication.",
                    f"Gauge blast radius safely by counting rather than dumping objects: "
                    f"`ldapsearch -x -H ldap://{svc.ip}:{svc.port} -b '{base or '<baseDN>'}' "
                    f"'(objectClass=*)' dn | grep -c '^dn:'`.",
                    f"Corroborate with the scripted check: "
                    f"`nmap -p {svc.port} --script ldap-rootdse,ldap-search {svc.ip}` and compare its "
                    f"enumerated entries against the manual results.",
                ],
                impact="An unauthenticated attacker on the internal network can inventory the entire "
                       "directory: a full user list (enabling password spraying against valid accounts "
                       "with no lockout risk from guessed usernames), servicePrincipalName values that "
                       "pinpoint Kerberoastable service accounts, userAccountControl flags that reveal "
                       "accounts with DONT_REQ_PREAUTH set for AS-REP roasting, and group memberships "
                       "that chart the shortest path to Domain Admins. Description and comment fields on "
                       "accounts frequently hold plaintext or legacy passwords that are harvested "
                       "directly from this read-only access. Together this reconnaissance converts "
                       "anonymous LDAP into offline credential cracking and precisely targeted privilege "
                       "escalation, all without generating a single failed-authentication event. Because "
                       "the same accounts and passwords are commonly reused across mail, VPN, and "
                       "workstation logons, one cracked ticket or reused credential frequently cascades "
                       "into broad lateral movement and, ultimately, full domain compromise.",
                remediation="On Active Directory, deny anonymous directory access by ensuring the "
                            "seventh character of the dsHeuristics attribute (CN=Directory Service,"
                            "CN=Windows NT,CN=Services,CN=Configuration) is not set to 2, remove the "
                            "Anonymous Logon and Everyone SIDs from the Pre-Windows 2000 Compatible "
                            "Access group, and enforce the 'Domain controller: LDAP server signing "
                            "requirements' policy together with LDAP channel binding. On OpenLDAP, set "
                            "`disallow bind_anon` and `require authc` in the slapd/cn=config settings and "
                            "write explicit ACLs (for example `access to * by users read by anonymous "
                            "none`) so unauthenticated sessions see nothing beyond a minimal RootDSE. "
                            "Apply least privilege so even authenticated principals can read only the "
                            "attributes they genuinely need, and expose the directory over LDAPS "
                            "(636/3269) rather than plaintext. Finally, alert at the directory or network "
                            "layer on broad-scope or high-volume anonymous searches to detect enumeration "
                            "in progress.",
                evidence=(self.grab(ldapsearch_out, "namingContexts", 800) or
                          self.grab(combined, "rootdse", 800)),
                references=["https://cwe.mitre.org/data/definitions/287.html",
                            "https://datatracker.ietf.org/doc/html/rfc4513"],
            ))

        # LDAP cleartext (plain 389/3268 without TLS)
        if svc.port in (389, 3268):
            findings.append(self.finding(
                svc,
                title="LDAP Offered Over Cleartext (No LDAPS/StartTLS Enforcement)",
                description=("This directory answers on the plaintext LDAP port (389, or 3268 for the "
                             "Global Catalog) with no transport encryption negotiated, so the entire "
                             "LDAP session travels as cleartext on the wire. LDAP (RFC 4511) provides "
                             "confidentiality only when wrapped in TLS — either LDAPS (implicit TLS on "
                             "636/3269) or a StartTLS extended operation on 389 — and this endpoint does "
                             "not require either before authentication. A simple bind places the bind DN "
                             "and its password as an unprotected octet string directly inside the "
                             "BindRequest PDU, so any credential used to authenticate here is exposed "
                             "verbatim, and every search filter, returned attribute, and directory value "
                             "is equally readable. On a switched internal network the attacker need not "
                             "sit inline: ARP or LLMNR/NBT-NS spoofing, a SPAN/mirror port, or a "
                             "compromised host on the same VLAN is enough to passively capture the "
                             "session. Because the credentials bound over LDAP are typically domain or "
                             "service accounts, a single intercepted simple bind hands the attacker "
                             "reusable directory credentials rather than a throwaway."),
                cwe="CWE-319: Cleartext Transmission of Sensitive Information",
                cvss_score=5.9,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm no implicit TLS is required on this port: "
                    f"`nmap -p {svc.port} --script ldap-rootdse {svc.ip}` returns RootDSE data over the "
                    f"plaintext channel with no TLS handshake.",
                    f"Check whether StartTLS is even offered: "
                    f"`ldapsearch -x -H ldap://{svc.ip}:{svc.port} -s base -b '' supportedExtension` and "
                    f"note whether the OID `1.3.6.1.4.1.1466.20037` (StartTLS) is advertised; even when "
                    f"listed it is not enforced on 389.",
                    f"Start a capture on the test path: "
                    f"`tcpdump -i <iface> -A host {svc.ip} and port {svc.port} -w ldap.pcap`.",
                    f"Perform a simple bind with a disposable test credential over the plaintext port: "
                    f"`ldapsearch -x -H ldap://{svc.ip}:{svc.port} "
                    "-D '<user>' -w '<pass>' -b '<baseDN>'`.",
                    "Open the capture (for example in Wireshark with the display filter "
                    "`ldap.bindRequest`) and observe the bind DN and the password field carried as "
                    "readable cleartext, confirming credentials are exposed on the wire.",
                    "Confirm directory content is also cleartext by locating the `searchResEntry` "
                    "attribute values in the same capture, showing that queried data — not just "
                    "credentials — traverses the network unprotected.",
                ],
                impact="A network-positioned attacker who captures one simple bind obtains the bind "
                       "account's DN and cleartext password straight from the LDAP PDU — and on a domain "
                       "controller or Global Catalog that account is usually a domain user or a service "
                       "account holding directory read access. Those credentials are immediately reusable "
                       "against LDAP itself and, through password reuse, against SMB, mail, VPN, and RDP, "
                       "turning a passive capture into authenticated access and lateral movement. Every "
                       "query and returned attribute in the same session — group memberships, account "
                       "attributes, and any sensitive values stored in the directory — is disclosed in "
                       "cleartext as well. In an Active Directory environment, intercepting a single "
                       "privileged bind can seed a path from a foothold on one VLAN to full domain "
                       "compromise.",
                remediation="Require encrypted transport for all LDAP: publish LDAPS on 636/3269 with a "
                            "valid, trusted certificate and/or require the StartTLS extended operation on "
                            "389, then refuse simple binds that arrive on an unprotected connection. On "
                            "Active Directory, enforce this with the 'Domain controller: LDAP server "
                            "signing requirements' policy set to 'Require signing' and enable LDAP channel "
                            "binding (the ADV190023 hardening) so unsigned, cleartext simple binds are "
                            "rejected. On OpenLDAP, set `security ssf=128` (and `simple_bind=128`) in the "
                            "slapd configuration so binds require a TLS-protected session, and disable "
                            "anonymous and unauthenticated binds. As defense in depth, segment the network "
                            "so only management hosts can reach the directory ports, and monitor for "
                            "cleartext simple binds and for LDAP traffic on 389/3268 originating outside "
                            "expected ranges.",
                evidence=self.grab(combined, "ldap", 300) or combined[:300],
                references=["https://cwe.mitre.org/data/definitions/319.html",
                            "https://support.microsoft.com/en-us/topic/2020-ldap-channel-binding-and-ldap-signing-requirements-for-windows-ef185fbf-6d59-06d1-c2e1-eecf37f9d3a2"],
            ))

        if not findings:
            self.log(f"{svc.ip}:{svc.port} LDAP: no anonymous access detected")
        return findings
