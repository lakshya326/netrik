"""SSH (22) service checks."""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule

WEAK_KEX = ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1", "gss-", "rsa1024-sha1"]
WEAK_CIPHERS = ["3des-cbc", "des-cbc", "arcfour", "arcfour128", "arcfour256",
                "blowfish-cbc", "cast128-cbc", "aes128-cbc", "aes192-cbc",
                "aes256-cbc", "rijndael-cbc"]
WEAK_MACS = ["hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-ripemd160", "umac-64"]


class SSHModule(BaseModule):
    name = "ssh"
    ports = [22, 2222]
    proto = "tcp"
    service_hints = ["ssh"]

    NSE = "banner,ssh2-enum-algos,ssh-hostkey,ssh-auth-methods,sshv1"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; SSH checks skipped")
            return findings

        r = self.nmap(svc, scripts=self.NSE,
                      script_args="ssh_hostkey=full")
        out = r.out

        # Prefer ssh-audit if available for higher-fidelity algo analysis.
        audit_out = ""
        if self.have("ssh-audit"):
            a = self.sh(["ssh-audit", "-p", str(svc.port), svc.ip], timeout=120)
            audit_out = a.out

        combined = out + "\n" + audit_out

        # 1) SSHv1 protocol --------------------------------------------------
        if re.search(r"sshv1.*true|protocol 1\.", combined, re.I) or \
                "SSH-1" in combined:
            findings.append(self.finding(
                svc,
                title="SSH Protocol Version 1 Supported",
                description=("The server still supports SSH protocol version 1, a transport that was "
                             "deprecated more than two decades ago and compiled out of every current SSH "
                             "implementation. SSH-1 protects packet integrity with a non-cryptographic "
                             "CRC-32 checksum rather than a keyed MAC, which enables the CRC-32 "
                             "compensation attack (CVE-2001-0572): an active man-in-the-middle can inject "
                             "chosen ciphertext into the stream and, against the CBC-mode ciphers SSH-1 "
                             "mandates, tamper with or recover plaintext without knowing the session key. "
                             "The protocol negotiates a single session key with no modern "
                             "Diffie-Hellman/ECDH exchange and provides no forward secrecy, so recorded "
                             "traffic stays decryptable if the server key is ever exposed. A banner of "
                             "`SSH-1.99` is worse still because it offers both v1 and v2, letting an "
                             "attacker who controls the network force a downgrade to the broken v1 "
                             "protocol during negotiation. Any client that speaks or falls back to v1 "
                             "therefore exposes its authentication and session data to decryption and "
                             "injection by anyone able to sit inline on the LAN."),
                cwe="CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                steps=[
                    f"Grab the raw identification string: `nmap -p {svc.port} -sV --script banner {svc.ip}` and note whether it begins with `SSH-1.` or `SSH-1.99` (1.99 signals a combined v1/v2 server).",
                    f"Run: `nmap -p {svc.port} --script sshv1 {svc.ip}`.",
                    "Observe the `sshv1: true` result, which confirms the server advertises support for SSH protocol 1.",
                    f"Confirm the negotiation manually: `ssh -1 {svc.ip}` (or `ssh -o Protocol=1`) establishes a v1 session instead of being rejected.",
                    f"Record the exact legacy version without exploiting anything: `ssh -vv -1 {svc.ip}` and capture the `Remote protocol version 1.x` line from the verbose handshake output.",
                    "Read the software/version from the banner so the underlying end-of-life SSH daemon (typically OpenSSH earlier than 7.6, where v1 was removed) can be identified for remediation.",
                ],
                impact="An attacker positioned on the same LAN segment via ARP or LLMNR/NBT-NS spoofing, a "
                       "SPAN/mirror port, or a compromised neighbouring host can actively manipulate an "
                       "SSH-1 session to decrypt credentials and command output, or silently downgrade a "
                       "v1.99 handshake so that even a v2-capable client negotiates the broken protocol. "
                       "Credentials recovered this way frequently unlock other systems because operators "
                       "reuse SSH passwords across the estate, so a single intercepted login can seed "
                       "lateral movement and, where the account is privileged, full host compromise. File "
                       "transfers and interactive command output carried over the session are exposed the "
                       "same way, leaking configuration, keys, and data that accelerate the wider attack.",
                remediation="Disable protocol 1 completely: ensure `Protocol 2` is set (and remove any "
                            "`Protocol 1` or `Protocol 1,2` directive) in `/etc/ssh/sshd_config`, reload "
                            "with `systemctl reload sshd`, and confirm the banner now reports `SSH-2.0`. "
                            "Because current OpenSSH has v1 removed at compile time, its presence usually "
                            "indicates an end-of-life OpenSSH (pre-7.6) or a third-party daemon that must "
                            "be upgraded to a vendor-supported release. As defence in depth, restrict SSH "
                            "to a management VLAN or bastion, enforce key-based authentication, and add an "
                            "IDS signature that alerts on any SSH-1 protocol negotiation.",
                evidence=self.grab(combined, "sshv1") or self.grab(combined, "SSH-1"),
                references=["https://cwe.mitre.org/data/definitions/327.html", "https://www.openssh.com/legacy.html"],
            ))

        # 2) Weak algorithms -------------------------------------------------
        found_kex = [k for k in WEAK_KEX if k in combined]
        found_ciph = [c for c in WEAK_CIPHERS if re.search(rf"\b{re.escape(c)}\b", combined)]
        found_macs = [m for m in WEAK_MACS if re.search(rf"\b{re.escape(m)}\b", combined)]
        weak = found_kex + found_ciph + found_macs
        if weak:
            findings.append(self.finding(
                svc,
                title="SSH Server Supports Weak Cryptographic Algorithms",
                description=("The SSH server's algorithm negotiation still offers key-exchange, cipher, "
                             "or MAC primitives that are cryptographically weak or formally deprecated by "
                             "RFC 9142 and current OpenSSH defaults. In the SSH-2 handshake each side "
                             "selects the first mutually supported algorithm from the peer's ordered "
                             "list, so as long as these remain in the server's offer a legacy or "
                             "downgrade-capable client will negotiate them. The weak algorithms "
                             "advertised here are: " + ", ".join(sorted(set(weak))) + ". Each carries a "
                             "concrete weakness: SHA-1 and Group1/group-exchange-SHA1 key exchanges rely "
                             "on broken hashing and small (1024-bit) MODP groups exposed to Logjam-style "
                             "precomputation; CBC-mode ciphers such as `3des-cbc`, `aes*-cbc`, and "
                             "`blowfish-cbc` are vulnerable to the SSH CBC plaintext-recovery attack "
                             "(CVE-2008-5161) because SSH encrypts the packet length in-band; `arcfour`/"
                             "RC4 has documented keystream biases; and truncated or MD5-based MACs "
                             "(`hmac-md5`, `umac-64`, the `-96` variants) provide inadequate integrity "
                             "strength. Because algorithms are chosen before authentication, an attacker "
                             "who can capture or influence the session gains a materially cheaper path to "
                             "recovering plaintext or forging packets than a modern AEAD suite would "
                             "permit."),
                cwe="CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                steps=[
                    f"Enumerate the server's algorithm offer: `nmap -p {svc.port} --script ssh2-enum-algos {svc.ip}` "
                    f"(or, for higher fidelity, `ssh-audit {svc.ip}`).",
                    "Review the returned `kex_algorithms`, `encryption_algorithms`, and `mac_algorithms` lists in both directions.",
                    "Confirm the weak algorithms named above appear in the server's offer (ssh-audit flags them `[warn]`/`[fail]`), proving they are negotiable rather than merely legacy client fallbacks.",
                    f"Manually confirm a flagged cipher is actually accepted, not just listed: `ssh -p {svc.port} -o Ciphers=aes256-cbc -o BatchMode=yes -vv {svc.ip}` (swap in one of the CBC ciphers above) and watch the transport negotiate the weak cipher before authentication is even attempted.",
                    "Cross-check the daemon version from the banner to confirm whether the weak algorithms stem from an outdated OpenSSH build that likely lacks other security fixes.",
                ],
                impact="An attacker who can passively capture an SSH session — straightforward on a "
                       "switched LAN via ARP or LLMNR/NBT-NS spoofing, a mirror port, or a compromised "
                       "host on the same VLAN — can target these weak primitives to recover session "
                       "plaintext such as credentials, command output, and transferred files, or, with "
                       "an active position, tamper with packets guarded only by a weak MAC. The CBC and "
                       "RC4 weaknesses in particular have public tooling, lowering the skill and time "
                       "needed to exploit a recorded handshake. While less immediately catastrophic than "
                       "a cleartext protocol, these algorithms erode the confidentiality and integrity "
                       "guarantees the organisation depends on SSH to provide, and their presence "
                       "commonly signals an outdated daemon carrying further unpatched vulnerabilities.",
                remediation=("Restrict the daemon to modern, AEAD-preferred algorithms in "
                             "`/etc/ssh/sshd_config`, for example "
                             "`KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512`, "
                             "`Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com`, and "
                             "`MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com`, then reload sshd and "
                             "re-run `ssh-audit` to confirm no weak algorithm remains in the offer. Remove every CBC "
                             "cipher, `arcfour`/RC4 variant, SHA-1 key exchange, and MD5/64-bit or `-96` truncated MAC "
                             "rather than merely re-ordering them, since a client can still select any algorithm that is "
                             "offered. Follow the ssh-audit hardening guide for your OS version and upgrade OpenSSH to a "
                             "currently supported release so weak defaults are dropped upstream, and monitor for clients "
                             "still requesting legacy algorithms so they can be remediated."),
                evidence=(audit_out[:1200] if audit_out else self.grab(out, "ssh2-enum-algos", 1200)),
                references=["https://www.ssh-audit.com/hardening_guides.html", "https://nvd.nist.gov/vuln/detail/CVE-2008-5161"],
            ))

        # 3) Password authentication enabled --------------------------------
        if re.search(r"ssh-auth-methods", out) and re.search(r"password", out, re.I):
            findings.append(self.finding(
                svc,
                title="SSH Password Authentication Enabled",
                description=("The SSH daemon advertises `password` in its list of accepted "
                             "authentication methods, so any client can attempt to log in with a "
                             "username and password directly over the network. Unlike public-key "
                             "authentication — where the private key never leaves the client and cannot "
                             "be guessed — password authentication turns the service into a continuously "
                             "available online oracle: every connection lets an attacker submit another "
                             "credential guess. This makes the host a standing target for brute-force, "
                             "password-spraying, and credential-stuffing with passwords harvested from "
                             "third-party breaches or phishing. The exposure is amplified on internal "
                             "networks, where captured NTLM/Kerberos material, LDAP directory data, and "
                             "reused local passwords give an attacker realistic guesses, and where a "
                             "single valid password yields a full interactive shell rather than access "
                             "to one application. This finding does not assert that a weak password "
                             "exists — only that the mechanism which makes weak or reused passwords "
                             "remotely exploitable is enabled and unrestricted."),
                cwe="CWE-262: Not Using Password Aging / CWE-521: Weak Password Requirements",
                cvss_score=4.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Enumerate the accepted authentication methods: `nmap -p {svc.port} --script ssh-auth-methods "
                    f"--script-args ssh.user=root {svc.ip}`.",
                    "Observe `password` (and/or `keyboard-interactive`) listed among the supported authentication methods returned by the server.",
                    f"Corroborate directly from the client: `ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no {svc.ip} -p {svc.port}` reaches an interactive password prompt instead of being rejected.",
                    "Check whether the exposure is unrestricted by reading `sshd -T | grep -Ei 'passwordauthentication|permitrootlogin|maxauthtries'` on the host, confirming password auth is `yes` and not gated behind MFA.",
                    "Do not attempt live guessing here; note the reachable accounts (for example `root` and service users) whose password login this enables so the blast radius can be described without brute-forcing.",
                ],
                impact="With password authentication exposed, an attacker on the network can run "
                       "low-and-slow password spraying against known or enumerated usernames (root, "
                       "service accounts such as `git`/`oracle`, or employee IDs from OSINT), reusing "
                       "credentials leaked in breaches or captured elsewhere on the internal network. A "
                       "single successful guess grants an interactive shell, from which the attacker can "
                       "read data, harvest SSH keys and cached credentials for onward movement, and "
                       "attempt local privilege escalation to root. On estates where the same passwords "
                       "recur across many hosts, one recovered SSH password often unlocks a large "
                       "fraction of the fleet, turning this into a foothold for widespread compromise or "
                       "ransomware staging.",
                remediation=("Move to key-based authentication and disable passwords: deploy authorized "
                             "public keys, then set `PasswordAuthentication no` and "
                             "`KbdInteractiveAuthentication no` (also `ChallengeResponseAuthentication no` "
                             "on older builds) in `/etc/ssh/sshd_config` and reload sshd. Where "
                             "interactive password login is genuinely required, put it behind MFA (for "
                             "example a TOTP PAM module with "
                             "`AuthenticationMethods publickey,keyboard-interactive`) and add brute-force "
                             "protection via `fail2ban`, `MaxAuthTries`, and `LoginGraceTime` plus "
                             "per-source rate limiting at the firewall. As defence in depth, restrict SSH "
                             "to a management network or bastion, disable direct root login with "
                             "`PermitRootLogin no`, and forward authentication logs to a SIEM with "
                             "alerting on repeated failures and on successful logins from unexpected "
                             "sources."),
                evidence=self.grab(out, "ssh-auth-methods"),
                references=["https://cwe.mitre.org/data/definitions/521.html", "https://cwe.mitre.org/data/definitions/307.html"],
            ))

        # 4) Optional credential test ---------------------------------------
        if self.creds_enabled and self.have("hydra"):
            findings += self._cred_test(svc)

        if not findings:
            self.log(f"{svc.ip}:{svc.port} SSH: no issues detected")
        return findings

    def _cred_test(self, svc):
        wl = self.cfg("creds_file_ssh")
        if not wl:
            return []
        self.log(f"{svc.ip}:{svc.port} running throttled SSH credential test "
                 f"(lockout-aware, low rate)")
        r = self.sh(["hydra", "-C", wl, "-t", "3", "-w", "8", "-f",
                     "-o", "-", f"ssh://{svc.ip}:{svc.port}"], timeout=600)
        hits = re.findall(r"login:\s*(\S+)\s+password:\s*(\S+)", r.out)
        if not hits:
            return []
        creds = ", ".join(f"{u}:{p}" for u, p in hits)
        return [self.finding(
            svc,
            title="SSH Weak / Default Credentials",
            description=(f"A throttled, lockout-aware credential test authenticated successfully to this "
                         f"SSH service using username/password pairs drawn from a standard "
                         f"weak-and-default credential list, confirming at least one account with a "
                         f"guessable password: {creds}. This is not a theoretical exposure — the daemon "
                         f"accepted the login, proving the account is reachable and its password appears "
                         f"in publicly known wordlists (vendor defaults, common passwords, or "
                         f"credentials leaked in past breaches). Weak or default SSH passwords typically "
                         f"stem from appliance/IoT firmware defaults left unchanged, hastily provisioned "
                         f"service accounts, or predictable passwords that were never rotated. Because "
                         f"SSH grants a full interactive shell rather than access to a single "
                         f"application, a valid pair is among the most valuable footholds an attacker "
                         f"can obtain on an internal network, and the same credential frequently works on "
                         f"other hosts and management interfaces, extending the blast radius well beyond "
                         f"this system."),
            cwe="CWE-521: Weak Password Requirements",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            steps=[
                f"Reproduce with the throttled, lockout-aware test: `hydra -C {wl} -t 3 -w 8 -f ssh://{svc.ip}:{svc.port}` (low parallelism and a wait interval to avoid account lockout).",
                "Observe hydra reporting a valid `login: <user> password: <pass>` pair for the service, confirming the credential list contained a working password.",
                f"Independently verify the pair outside the brute-force tool: `ssh <user>@{svc.ip} -p {svc.port}` and authenticate with the recovered password to reach a shell prompt.",
                "Once logged in, run `id` and `sudo -n -l 2>/dev/null` to record the account's privilege level and any passwordless sudo rights — this gauges blast radius without changing anything on the host.",
                "Check credential reuse safely by confirming whether the same pair is accepted on peer hosts (for example `ssh -o BatchMode=yes <user>@<other-host>`), and note matches to scope lateral-movement exposure.",
            ],
            impact="These credentials give an attacker an immediate interactive shell on the host with "
                   "the compromised account's privileges, from which they can read and exfiltrate local "
                   "data, dump other users' SSH private keys and `known_hosts` to map and pivot to "
                   "further systems, and search for sudo rights or local exploits to escalate to root. "
                   "If the account is a shared service or default vendor account, the same "
                   "username/password very often authenticates to peer hosts, network appliances, and "
                   "management consoles across the environment, enabling rapid lateral movement. From a "
                   "single confirmed foothold like this an attacker can realistically progress to domain "
                   "or infrastructure compromise, deploy persistence, and stage data theft or "
                   "ransomware — this is the most directly actionable, highest-severity class of finding.",
            remediation=("Rotate the exposed credential immediately on every system where it is used, "
                         "not just this host, and treat the account as compromised until proven "
                         "otherwise. Eliminate the root cause by disabling password authentication in "
                         "favour of per-user SSH keys (`PasswordAuthentication no`), removing or "
                         "renaming default vendor accounts, and enforcing a strong password policy with "
                         "MFA for any account that must keep interactive login. Add brute-force "
                         "resistance (`fail2ban`, `MaxAuthTries`, firewall rate limiting) and give "
                         "non-interactive service accounts a `nologin` shell, then review the account's "
                         "necessity, privilege level, and sudo entitlements. Finally, audit "
                         "authentication logs for earlier successful logins with this credential to "
                         "determine whether it has already been abused, and monitor for future logins "
                         "from unexpected sources."),
            evidence=creds,
            references=["https://cwe.mitre.org/data/definitions/521.html", "https://cwe.mitre.org/data/definitions/1392.html"],
        )]
