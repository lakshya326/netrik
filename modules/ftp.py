"""FTP (21 / 990) service checks."""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule


class FTPModule(BaseModule):
    name = "ftp"
    ports = [21, 990]
    proto = "tcp"
    service_hints = ["ftp"]

    NSE = ("banner,ftp-anon,ftp-bounce,ftp-syst,ftp-vsftpd-backdoor,"
           "ftp-proftpd-backdoor,ftp-vuln-cve2010-4221,ssl-cert")

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; FTP checks skipped")
            return findings

        r = self.nmap(svc, scripts=self.NSE)
        out = r.out
        loc = f"{svc.ip}:{svc.port}"

        # 1) Anonymous login -------------------------------------------------
        if re.search(r"Anonymous FTP login allowed", out, re.I):
            writable = bool(re.search(r"\bdrwx", out)) or "STOR" in out
            findings.append(self.finding(
                svc,
                title="Anonymous FTP Access Enabled",
                description=(
                    "This FTP service accepts anonymous authentication as described in "
                    "RFC 1635, so any unauthenticated user who can reach the FTP port may log "
                    "in by supplying the username 'anonymous' (or the alias 'ftp') together "
                    "with an arbitrary string — conventionally an email address — as the "
                    "password. Anonymous FTP was designed for public, typically read-only file "
                    "distribution, but it is routinely left enabled by default packaging or "
                    "forgotten after a migration or testing phase, which exposes the entire "
                    "configured FTP root to every host on the internal network with no per-user "
                    "accountability or audit trail. Once the server returns a 230 "
                    "login-successful reply the attacker holds a fully authenticated session "
                    "and can traverse directories, enumerate every file and folder name, and "
                    "download any object the underlying service account is permitted to read. "
                    "On a shared internal file server this commonly leaks internal documents, "
                    "application configuration, database exports, or backup archives that were "
                    "never intended to be reachable without credentials. "
                    + ("Directory listings returned world-writable entries (drwx permissions) "
                       "or the server advertised STOR support, so an attacker can also upload "
                       "arbitrary files; where that directory is later served over HTTP, "
                       "executed by a scheduled task, or synchronised to another host, the "
                       "write primitive escalates toward code execution." if writable else
                       "Enumeration confirmed read access to hosted content; no writable "
                       "location was observed during this assessment.")),
                cwe="CWE-287: Improper Authentication",
                cvss_score=9.1 if writable else 7.5,
                cvss_vector=("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" if writable
                             else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                steps=[
                    f"Confirm the service is listening and fingerprint it: `nmap -p {svc.port} -sV {svc.ip}`, which should return an FTP banner.",
                    f"Open an interactive session: `ftp {svc.ip} {svc.port}`.",
                    "At the `Name:` prompt enter `anonymous` and, when prompted for a password, supply any value such as an email address; RFC 1635 permits an empty or arbitrary password here.",
                    "Confirm the login by observing a `230` reply (for example `230 Login successful.`), which proves the anonymous session was accepted.",
                    "Run `ls -la` (or `dir`) to enumerate readable files and directories and gauge blast radius, noting any sensitive filenames, credentials, or configuration exposed."
                    + ("" if not writable else
                       " Confirm write access non-destructively by uploading a small benign marker file with `put testfile.txt`, verifying the STOR succeeds, then removing it with `delete testfile.txt`."),
                    f"Corroborate with the safe automated check: `nmap -p {svc.port} --script ftp-anon {svc.ip}`, which reports `Anonymous FTP login allowed`.",
                ],
                impact=(
                    "An anonymous, network-adjacent attacker can inventory and exfiltrate every "
                    "file the FTP service account can read, which on internal file servers "
                    "frequently includes source code, backups, database dumps, network diagrams, "
                    "and configuration files containing hard-coded credentials or API keys. Any "
                    "secrets recovered this way are commonly reused against domain accounts, "
                    "databases, and management interfaces, turning a read-only file exposure into "
                    "a foothold for lateral movement across the estate. "
                    + ("Because the root is also writable, the attacker can plant malicious "
                       "content — a web shell, a poisoned script consumed by a scheduled job, or "
                       "a trojanised installer — and pivot from file disclosure to remote code "
                       "execution wherever that directory is served or executed." if writable else "")),
                remediation=(
                    "Disable anonymous access unless public file distribution is an explicit, "
                    "documented business requirement. On vsftpd set `anonymous_enable=NO` (and "
                    "`anon_upload_enable=NO`, `anon_mkdir_write_enable=NO` if any anonymous block "
                    "is retained); on ProFTPD remove the `<Anonymous>` block or its `<Limit "
                    "LOGIN>` allow rule; on Microsoft IIS FTP disable the Anonymous "
                    "authentication provider. Require named, authenticated accounts, confine each "
                    "user to their own directory with `chroot_local_user=YES`, and grant write "
                    "permission only where genuinely needed. As defense in depth, replace "
                    "plaintext FTP with SFTP over SSH or FTPS, restrict reachability with "
                    "host-based firewall rules, and enable connection and transfer logging so "
                    "anonymous or unexpected access is alerted on."),
                evidence=_grab(out, "ftp-anon"),
                references=[
                    "https://cwe.mitre.org/data/definitions/287.html",
                    "https://nmap.org/nsedoc/scripts/ftp-anon.html",
                    "https://datatracker.ietf.org/doc/html/rfc1635",
                ],
            ))

        # 2) vsftpd 2.3.4 backdoor -------------------------------------------
        if re.search(r"vsftpd 2\.3\.4", out) or "This installation has been backdoored" in out \
                or re.search(r"ftp-vsftpd-backdoor.*VULNERABLE", out, re.I | re.S):
            findings.append(self.finding(
                svc,
                title="vsftpd 2.3.4 Backdoor Command Execution (CVE-2011-2523)",
                description=(
                    "The host is running vsftpd 2.3.4, the specific build whose distribution "
                    "tarball on the official mirror was trojanised in mid-2011 (CVE-2011-2523). "
                    "The injected code adds a hidden trigger to the login handler: when a USER "
                    "command supplies a username containing the smiley sequence ':)', the daemon "
                    "spawns a shell bound to TCP port 6200 and listens for connections. Any "
                    "unauthenticated attacker who can reach the FTP port can send the poisoned "
                    "username, then connect to 6200 and receive an interactive shell running "
                    "with vsftpd's privileges — typically root, because the service is usually "
                    "started by init or systemd as the superuser. No valid credentials, no "
                    "memory-corruption exploit, and no user interaction are required, which makes "
                    "this one of the most reliable single-shot remote compromises still found on "
                    "legacy Linux hosts."),
                cwe="CWE-78: Improper Neutralization of Special Elements used in an OS Command",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Fingerprint the service banner: `nmap -p {svc.port} -sV {svc.ip}` and confirm it reports `vsftpd 2.3.4`, the only release carrying this backdoor.",
                    f"Cross-check the banner manually: `nc {svc.ip} {svc.port}` and read the `220` greeting, which on affected hosts advertises the 2.3.4 version string.",
                    f"Run the safe detection script: `nmap -p {svc.port} --script ftp-vsftpd-backdoor {svc.ip}`.",
                    "Observe the script report the state as `VULNERABLE`; the NSE check safely trips the trigger and probes for the 6200 listener without running attacker-supplied commands.",
                    "Correlate the exposure of TCP 6200 against the firewall and segmentation policy to judge whether the backdoor listener is reachable from untrusted segments, which determines real-world exploitability.",
                    "Do NOT launch the exploit or open a shell against production; the detection evidence above is sufficient to qualify the finding, so record it and escalate immediately.",
                ],
                impact=(
                    "This is unauthenticated remote code execution as root, the highest-impact "
                    "outcome for a single service. An attacker gains a full interactive shell "
                    "with which they can read and alter any file, harvest local and cached domain "
                    "credentials, install persistence, and disable logging on the host. Because "
                    "internal file servers are typically well-connected and trusted, the "
                    "compromised box becomes an ideal pivot for scanning and attacking adjacent "
                    "systems, moving laterally toward domain controllers, and staging ransomware "
                    "or data exfiltration across the environment."),
                remediation=(
                    "Treat this as an emergency. Remove the trojanised binary and install a "
                    "current vsftpd release from your distribution's signed package repository "
                    "(for example `apt-get install --reinstall vsftpd` or `yum reinstall vsftpd` "
                    "on a patched OS), verifying the package signature and checksum against the "
                    "vendor. Because a reachable backdoor implies the host may already be "
                    "compromised, handle it as an incident: isolate the system, hunt for a "
                    "listener on TCP 6200 and other unexpected processes, review auth and shell "
                    "history, and rotate every credential stored on or used from the host. As "
                    "defense in depth, restrict inbound FTP to authorised management networks, "
                    "deny the server outbound connectivity it does not need, and add IDS "
                    "signatures for the ':)' USER trigger and connections to port 6200."),
                evidence=_grab(out, "ftp-vsftpd-backdoor") or _grab(out, "vsftpd"),
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2011-2523",
                    "https://nmap.org/nsedoc/scripts/ftp-vsftpd-backdoor.html",
                ],
            ))

        # 3) FTP bounce ------------------------------------------------------
        if re.search(r"ftp-bounce.*(bounce working|FTP bounce attack)", out, re.I):
            findings.append(self.finding(
                svc,
                title="FTP Bounce Attack Supported",
                description=(
                    "The server implements the classic active-mode FTP data channel (RFC 959) "
                    "and accepts PORT commands that name an IP address different from the "
                    "client's own — the flaw behind the FTP bounce attack (CWE-441). In active "
                    "FTP the client uses PORT to tell the server where to open the data "
                    "connection; a compliant-but-unhardened server never verifies that the "
                    "supplied address belongs to the control-connection peer, so an attacker can "
                    "direct the server to connect to any host and port. By combining PORT with "
                    "LIST or RETR the attacker makes the FTP server originate TCP connections on "
                    "their behalf, effectively turning it into a proxy that carries the FTP "
                    "server's own source address. This lets them port-scan and reach systems "
                    "that trust the FTP host or sit behind a firewall the attacker cannot cross "
                    "directly, while the resulting traffic is attributed back to the FTP server "
                    "rather than to the attacker."),
                cwe="CWE-441: Unintended Proxy or Intermediary",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the service and that active-mode transfers are offered: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Run the safe detection script: `nmap -p {svc.port} --script ftp-bounce {svc.ip}`.",
                    "Observe the script report `bounce working` (or `FTP bounce attack`), confirming the server relays PORT connections to third-party addresses.",
                    f"Manually verify: log in with `ftp {svc.ip} {svc.port}`, issue a `PORT` command naming an address you control, then a `LIST`; a `150`/`226` transfer response — rather than a `500 Illegal PORT command` rejection — proves the server did not validate the target.",
                    f"To scope the blast radius safely, probe a single benign port on one already-authorised host through the server: `nmap -b anonymous:test@{svc.ip} -p 80 <internal-target>`, and note whether the FTP server reaches it, rather than sweeping the network.",
                ],
                impact=(
                    "An attacker can use the FTP server as an anonymising relay to port-scan and "
                    "connect to internal systems that are unreachable from their own vantage "
                    "point, bypassing network segmentation and firewall rules that trust the FTP "
                    "host's address. This enables stealthy reconnaissance of protected subnets "
                    "and can reach services that only accept the FTP server's IP, with the "
                    "resulting traffic and logs attributed to the FTP host rather than the "
                    "attacker. In segmented environments the bounce primitive is frequently the "
                    "first pivot used to map and touch otherwise isolated management or database "
                    "tiers ahead of a targeted attack."),
                remediation=(
                    "Run a current FTP daemon that rejects PORT/EPRT commands whose address "
                    "differs from the control connection's peer — modern vsftpd and ProFTPD "
                    "enforce this by default, so ensure foreign-address relaying has not been "
                    "re-enabled and that a fixed `PassivePorts` range is used instead of "
                    "promiscuous active mode. Where active mode is not required, disable it and "
                    "mandate passive transfers, constraining any active data connection to the "
                    "client's own address. As defense in depth, restrict the FTP service to "
                    "required client networks with firewall rules, deny it outbound connectivity "
                    "to internal ranges it has no reason to reach, and decommission the service "
                    "entirely if it is not a documented business requirement."),
                evidence=_grab(out, "ftp-bounce"),
                references=[
                    "https://nmap.org/nsedoc/scripts/ftp-bounce.html",
                    "https://cwe.mitre.org/data/definitions/441.html",
                ],
            ))

        # 4) Cleartext protocol (plain FTP) ----------------------------------
        if svc.port != 990 and "AUTH TLS" not in out and "SSL" not in out.upper()[:200]:
            findings.append(self.finding(
                svc,
                title="FTP Transmits Credentials and Data in Cleartext",
                description=(
                    "This service speaks classic FTP (RFC 959) over a plaintext TCP control "
                    "channel with no transport encryption enforced — the server does not require "
                    "AUTH TLS/FTPS before authentication. FTP was designed with no "
                    "confidentiality guarantees: the USER and PASS commands, every directory "
                    "path and filename, and the full byte stream of transferred files traverse "
                    "the wire as cleartext. On a switched internal network an attacker need not "
                    "sit inline — ARP or LLMNR/NBT-NS spoofing, a SPAN/mirror port, a compromised "
                    "host on the same VLAN, or a rogue device on an unsecured switchport is "
                    "enough to passively capture the session. Because operators routinely reuse "
                    "these credentials on domain accounts, mail, or management interfaces, "
                    "harvesting a single FTP login frequently unlocks access far beyond this file "
                    "server."),
                cwe="CWE-319: Cleartext Transmission of Sensitive Information",
                cvss_score=5.9,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm no encryption is negotiated: `nmap -p {svc.port} --script ftp-syst,ssl-cert {svc.ip}` and note the absence of an AUTH TLS/SSL certificate response.",
                    f"Check manually whether explicit TLS is offered: connect with `ftp {svc.ip} {svc.port}` (or `nc {svc.ip} {svc.port}`) and issue `AUTH TLS`; a `500`/`502` reply confirms TLS is unavailable, while the login proceeding in clear confirms it is not enforced.",
                    f"On a host in the traffic path, start a capture: `tcpdump -i <iface> host {svc.ip} and port {svc.port} -A -w ftp.pcap`.",
                    f"From another host, authenticate to the service: `ftp {svc.ip} {svc.port}` and log in with any test account.",
                    "Inspect the capture (for example follow the TCP stream in Wireshark, or run `strings ftp.pcap`) and observe the `USER` and `PASS` commands, directory paths, and file contents rendered in readable cleartext, confirming credentials and data are exposed.",
                    "To gauge blast radius, note how many accounts and how much sensitive data flow over this channel and whether the same credentials are valid on other services.",
                ],
                impact=(
                    "An attacker positioned anywhere on the traffic path — via ARP/LLMNR "
                    "spoofing, a SPAN port, or a rogue device on the VLAN — can passively harvest "
                    "FTP usernames, passwords, and the full contents of every file transferred, "
                    "without triggering any authentication failure. Recovered credentials give "
                    "immediate access to the file server and, because password reuse is common, "
                    "frequently unlock domain accounts, mail, VPN, or management interfaces, "
                    "enabling lateral movement and privilege escalation. Captured file contents "
                    "may themselves contain configuration secrets, personal data, or "
                    "intellectual property, compounding the exposure into a data-breach and "
                    "account-takeover chain."),
                remediation=(
                    "Encrypt the transport: migrate to SFTP over SSH (a distinct protocol on "
                    "port 22 with no cleartext fallback) where possible, or enforce FTPS — "
                    "explicit AUTH TLS on the existing port or implicit FTPS on 990. On vsftpd "
                    "set `ssl_enable=YES`, `force_local_logins_ssl=YES`, and "
                    "`force_local_data_ssl=YES`, enable `ssl_tlsv1_2=YES`, and disable SSLv3 and "
                    "TLSv1.0; on ProFTPD load mod_tls and set `TLSRequired on`. Provision a "
                    "certificate from an internal CA, reject any plaintext login after the "
                    "change, and as defense in depth restrict FTP reachability to management "
                    "networks and monitor for cleartext authentication attempts."),
                evidence=_grab(out, "syst") or (out[:400]),
                references=[
                    "https://cwe.mitre.org/data/definitions/319.html",
                    "https://datatracker.ietf.org/doc/html/rfc4217",
                ],
            ))

        # 5) Optional credential testing (opt-in) ----------------------------
        if self.creds_enabled and self.have("hydra"):
            findings += self._cred_test(svc)

        if not findings:
            self.log(f"{loc} FTP: no issues detected")
        return findings

    def _cred_test(self, svc) -> List[Finding]:
        wl = self.cfg("creds_file_ftp")
        if not wl:
            return []
        self.log(f"{svc.ip}:{svc.port} running throttled FTP credential test")
        r = self.sh(["hydra", "-C", wl, "-t", "4", "-w", "5", "-f",
                     "-o", "-", f"ftp://{svc.ip}:{svc.port}"], timeout=600)
        hits = re.findall(r"login:\s*(\S+)\s+password:\s*(\S+)", r.out)
        if not hits:
            return []
        creds = ", ".join(f"{u}:{p}" for u, p in hits)
        return [self.finding(
            svc,
            title="FTP Weak / Default Credentials",
            description=("A throttled, opt-in credential test against this FTP service "
                         "succeeded using entries from a small list of default and commonly "
                         "reused username/password pairs, proving the service accepts weak "
                         "credentials (CWE-521). FTP performs authentication in cleartext with "
                         "no built-in lockout, rate limiting, or multi-factor challenge, so "
                         "accounts protected by vendor-default, blank, or guessable passwords "
                         "fall to a low-volume dictionary attack in seconds. Default and shared "
                         "service accounts of this kind are frequently left in place after "
                         "appliance or software installation and are documented publicly, making "
                         "them an attacker's first guess. The following valid login pair(s) were "
                         f"recovered and confirmed against the service: {creds}."),
            cwe="CWE-521: Weak Password Requirements",
            cvss_score=8.1,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            steps=[
                f"Confirm the service is reachable and identify the daemon: `nmap -p {svc.port} -sV {svc.ip}`.",
                f"Run a rate-limited, opt-in credential test against a curated default/common list: `hydra -C {wl} -t 4 -w 5 ftp://{svc.ip}:{svc.port}` (four parallel tasks keeps load low and avoids locking out legitimate users).",
                "Observe hydra report one or more `login: ... password: ...` lines identifying the recovered valid pairs.",
                f"Verify a hit manually to rule out false positives: `ftp {svc.ip} {svc.port}`, authenticate with a recovered pair, and confirm a `230` login-successful reply.",
                "Run `ls -la` on the resulting session to gauge blast radius — which files are readable and whether any directory is writable — without altering server content.",
                "Check whether the same username/password is a documented vendor default or is reused on other services, which dictates the wider risk.",
            ],
            impact=("The recovered credentials grant an attacker authenticated access to the "
                    "FTP server, exposing every file the account can read and enabling upload or "
                    "overwrite of content in any writable directory. Where the account is a "
                    "shared or default service login, that same weak password is commonly valid "
                    "on other systems, so the compromise seeds credential-stuffing and lateral "
                    "movement across the network. If a writable FTP directory is served over "
                    "HTTP or consumed by an automated job, the attacker can escalate from file "
                    "access to remote code execution, and any sensitive data on the share can be "
                    "exfiltrated outright."),
            remediation=("Immediately change the identified passwords and remove or disable any "
                         "default, vendor, or shared FTP accounts. Enforce a strong password "
                         "policy — long, unique, non-dictionary secrets — and, where the daemon "
                         "supports it, layer on failed-login throttling and lockout (for example "
                         "fail2ban watching the FTP log, or PAM-based controls) to blunt brute "
                         "force. Prefer key-based SFTP over password FTP, restrict the service to "
                         "required client networks, and monitor and alert on repeated "
                         "authentication failures and logins from unexpected sources."),
            evidence=creds,
            references=["https://cwe.mitre.org/data/definitions/521.html"],
        )]


def _grab(text: str, marker: str, span: int = 700) -> str:
    """Return a slice of tool output around a marker for evidence."""
    idx = text.lower().find(marker.lower())
    if idx == -1:
        return ""
    return text[max(0, idx - 40): idx + span].strip()
