"""Legacy UNIX services: finger (79), Berkeley r-services (512/513/514),
ident/auth (113), and X11 (6000/6001).

These are old, trust-based or cleartext protocols that are still occasionally
found on internal networks (old UNIX boxes, appliances, lab hosts). All checks
here are detection/validation only: we fingerprint the service and confirm the
insecure condition from real tool output. We never log in to abuse a trust
relationship, never capture X11 keystrokes/screenshots, and never brute-force.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule


class FingerModule(BaseModule):
    name = "finger"
    ports = [79]
    proto = "tcp"
    service_hints = ["finger"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; finger checks skipped")
            return findings

        out = self.nmap(svc, scripts="finger").out
        block = self.grab(out, "finger", span=1200)

        # The finger NSE only returns content when the service answers a query.
        # A real user table / user record contains recognisable field labels.
        has_users = bool(block) and bool(re.search(
            r"(Login|Directory|Shell|In real life|Last login|On since|"
            r"No Plan|No mail|Tty|Idle|Name:)", block, re.I))

        if has_users:
            findings.append(self.finding(
                svc,
                title="Finger User Enumeration",
                description=(
                    "The finger protocol (TCP 79, RFC 1288) is a legacy user-information service in which "
                    "`fingerd` answers unauthenticated queries about the host's user accounts. A bare query "
                    "(an empty line) returns the list of currently logged-in users, while a `user@host` query "
                    "returns that specific account's record; for each user the daemon discloses the login name, "
                    "the GECOS/real-name field from `/etc/passwd`, the home directory, the login shell, the "
                    "controlling TTY, idle and last-login times from `utmp`/`wtmp`, mail status, and the free-text "
                    "contents of the user's `~/.plan` and `~/.project` files. None of this requires credentials, so "
                    "any client that can reach the port harvests a complete, authoritative roster of valid "
                    "usernames and can see which are privileged, which are service accounts, and which "
                    "administrators are logged in right now. Username validity is the single scarcest input to "
                    "password-spraying and credential-stuffing campaigns, and finger hands it over for free — the "
                    "enumerated names feed directly into attacks on SSH, SMTP, VPN, and the domain, while the GECOS "
                    "real names fuel targeted phishing and the login/idle timing reveals when high-value accounts "
                    "are active. (`fingerd` is also historically notable as the buffer-overflow vector for the 1988 "
                    "Morris worm, underscoring that it has no place on a modern network.)"),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the port is open and fingerprinted as finger: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Run the detection script: `nmap -p {svc.port} --script finger {svc.ip}`, which issues a bare query and prints whatever user records the daemon returns.",
                    f"Enumerate currently logged-in users manually: `finger @{svc.ip}` "
                    f"(or `nc {svc.ip} 79`, then send an empty line and read the response).",
                    f"Probe a specific account to test validity: `finger root@{svc.ip}` "
                    "(and repeat for names such as `admin`, `oracle`, or `backup`) — a populated record proves the account exists, while a `no such user` reply proves it does not.",
                    "Observe the returned fields (login name, GECOS real name, home directory, login shell, TTY, "
                    "last-login and idle time), which confirm that valid usernames and account metadata are "
                    "disclosed without authentication.",
                ],
                impact=(
                    "By enumerating the full account list an unauthenticated attacker converts blind guessing into "
                    "a targeted operation: valid usernames drive password spraying against SSH, RDP, VPN, webmail, "
                    "and Active Directory, where a single weak or reused password yields a foothold. Knowing which "
                    "accounts are privileged (root, admin, service IDs) and which administrators are logged in at "
                    "that moment lets the attacker time intrusions and prioritise high-value targets. The GECOS real "
                    "names and home-directory layout supply raw material for convincing spear-phishing and for "
                    "guessing username conventions across the estate. On internal networks where the same accounts "
                    "back multiple systems, this reconnaissance materially shortens the path from initial access to "
                    "broad compromise."),
                remediation=(
                    "Decommission finger; it has no legitimate role on a modern network. Disable the daemon by "
                    "commenting out the `finger`/`in.fingerd` line in `/etc/inetd.conf`, removing the xinetd service "
                    "file (`/etc/xinetd.d/finger`), or running `systemctl disable --now finger.socket` on systemd "
                    "hosts, then confirm the port no longer listens with `ss -lnt '( sport = :79 )'`. If a genuine "
                    "legacy dependency forces it to remain, bind it to loopback and gate access with a host firewall "
                    "or TCP wrappers (`hosts.allow`/`hosts.deny`) so only specific management hosts can query it, and "
                    "strip any `~/.plan`/`~/.project` files that leak sensitive notes. As defence in depth, alert on "
                    "inbound connections to TCP 79 from unexpected sources, since in a modern environment such "
                    "traffic is almost certainly reconnaissance."),
                evidence=block[:800],
                references=[
                    "https://nmap.org/nsedoc/scripts/finger.html",
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://www.rfc-editor.org/rfc/rfc1288",
                ],
            ))
        elif block:
            self.note(svc, "finger responded but no user data was disclosed")

        if not findings:
            self.log(f"{loc} finger: no issues detected")
        return findings


class RServicesModule(BaseModule):
    name = "rservices"
    ports = [512, 513, 514]
    proto = "tcp"
    service_hints = ["exec", "login", "shell", "rexec", "rlogin", "rsh"]

    # port -> (client name, protocol description) for tailoring steps
    SVC = {
        512: ("rexec", "rexecd (remote execution; sends username + password inline)"),
        513: ("rlogin", "rlogind (remote login; trusts .rhosts / hosts.equiv)"),
        514: ("rsh", "rshd (remote shell; trusts .rhosts / hosts.equiv)"),
    }

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; r-services checks skipped")
            return findings

        out = self.nmap(svc).out  # -sV banner identification

        # Only emit when nmap actually identifies the open port as a Berkeley
        # r-service (exec/login/shell or the *d daemon names), not something else.
        if re.search(
                rf"\b{svc.port}/tcp\s+open\s+"
                r"(exec|login|shell|rexec|rlogin|rsh|rexecd|rlogind|rshd|klogin|kshell)\b",
                out, re.I):
            client, proto_desc = self.SVC.get(svc.port, ("rsh", "Berkeley r-service"))
            findings.append(self.finding(
                svc,
                title="Berkeley r-services Enabled (Cleartext + Host Trust)",
                description=(
                    f"This host exposes a Berkeley r-service on TCP {svc.port} ({proto_desc}), part of the "
                    "rexec/rlogin/rsh family BSD shipped in the 1980s, which predates any notion of network "
                    "cryptography. These protocols carry the username, password, and the entire interactive session "
                    "as cleartext, so anyone able to observe the segment reads the credentials straight off the wire. "
                    "Their more dangerous property is host-based trust: `rlogind` and `rshd` authenticate by source "
                    "address, consulting `/etc/hosts.equiv` and each user's `~/.rhosts`, and if a matching host — or "
                    "the wildcard `+`, which matches every host — is listed, the daemon grants a shell or runs the "
                    "supplied command with no password at all. Because that trust is keyed only on IP/hostname, data "
                    "an attacker on the same LAN can trivially spoof or obtain by ARP/DNS poisoning to sit on-path, a "
                    "permissive `.rhosts`/`hosts.equiv` entry is effectively unauthenticated remote command execution "
                    "as the trusted user. `rexecd` (512) instead takes an inline username and password, but it too "
                    "sends them in cleartext with no transport protection. In every case the attacker gains either "
                    "captured credentials or direct code execution as the target account, and r-service trust tends "
                    "to be transitive, so one compromised host often unlocks a whole cluster."),
                cwe="CWE-319: Cleartext Transmission of Sensitive Information / "
                    "CWE-287: Improper Authentication",
                cvss_score=8.1,
                cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                steps=[
                    f"Confirm the service and version: `nmap -p {svc.port} -sV {svc.ip}` "
                    f"— nmap reports the port open as `exec`, `login`, or `shell` (equivalently `rexecd`/`rlogind`/`rshd`), confirming a live Berkeley r-service.",
                    f"Identify the client for this port as `{client}` "
                    "(512=rexec, 513=rlogin, 514=rsh); each maps to a distinct daemon and trust model.",
                    "Enumerate host-based trust wherever you have read access: inspect `/etc/hosts.equiv` and any "
                    "user's `~/.rhosts`, and treat any line containing a bare `+` as a wildcard granting passwordless "
                    "access to the corresponding account from any source host.",
                    f"Start a passive capture on the path: "
                    f"`tcpdump -i <iface> host {svc.ip} and port {svc.port} -A`.",
                    "During a login initiated by an authorised operator, observe the username/password and full "
                    "session traversing the network in cleartext, confirming there is no transport encryption.",
                    "Do NOT abuse a trust relationship or authenticate against production to prove the flaw; "
                    "documenting the live daemon plus permissive trust or cleartext auth is sufficient.",
                ],
                impact=(
                    "An attacker with a foothold on the same segment can passively harvest the cleartext usernames "
                    "and passwords of everyone using the service, credentials that are frequently reused on SSH, the "
                    "domain, and management interfaces. Where `/etc/hosts.equiv` or a `~/.rhosts` file is permissive — "
                    "especially with a wildcard `+` — the attacker skips authentication entirely and obtains an "
                    "interactive shell or arbitrary command execution as the trusted user, up to and including root. "
                    "Because r-service trust is commonly configured mutually across a group of UNIX hosts, a single "
                    "compromise typically cascades: the attacker hops from host to host using the very trust "
                    "relationships the environment relies on, achieving broad lateral movement and, on high-value "
                    "systems, full administrative control."),
                remediation=(
                    "Decommission the r-services entirely and standardise on SSH, which provides encrypted transport "
                    "and cryptographic host/user authentication. Remove the daemons from `inetd`/`xinetd` (delete the "
                    "`exec`/`login`/`shell` lines or the `/etc/xinetd.d/r*` files) or mask the systemd units "
                    "(`systemctl mask --now rexec.socket rlogin.socket rsh.socket`), then verify with `ss -lnt` that "
                    "ports 512-514 no longer listen. Delete every `~/.rhosts` file and `/etc/hosts.equiv`, and never "
                    "use wildcard `+` trust; if a legacy application still depends on r-services, confine them to an "
                    "isolated management VLAN with strict host-firewall allow-lists and monitor for connections from "
                    "unexpected sources. Migrate the underlying passwordless-automation workflows to SSH public-key "
                    "authentication with `AllowUsers`/`Match` restrictions so they no longer rely on source-address "
                    "trust."),
                evidence=self.grab(out, f"{svc.port}/tcp") or out[:400],
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-1999-0651",
                    "https://cwe.mitre.org/data/definitions/319.html",
                    "https://www.rfc-editor.org/rfc/rfc1282",
                ],
            ))

        if not findings:
            self.log(f"{loc} rservices: no issues detected")
        return findings


class IdentModule(BaseModule):
    name = "ident"
    ports = [113]
    proto = "tcp"
    service_hints = ["ident", "auth", "identd"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; ident checks skipped")
            return findings

        out = self.nmap(svc).out  # -sV banner identification

        # Only emit when nmap identifies an actual ident/auth daemon on the port
        # (avoid tcpwrapped / unrelated services that happen to sit on 113).
        if re.search(rf"\b{svc.port}/tcp\s+open\s+\S*(ident|auth)\b", out, re.I) \
                and not re.search(rf"\b{svc.port}/tcp\s+open\s+\S*tcpwrapped", out, re.I):
            findings.append(self.finding(
                svc,
                title="Ident Service Information Disclosure",
                description=(
                    "The Identification Protocol (ident/auth, TCP 113, RFC 1413) lets a remote party ask a host "
                    "which local user owns the TCP connection between a given server port and client port, and this "
                    "daemon answers. When an attacker already holds any TCP connection to another service on the host "
                    "(for example an SSH or SMTP session they opened), they send that server-port/client-port pair to "
                    "113 and `identd` replies with a line such as `USERID : UNIX : <username>`, naming the local "
                    "account that owns the server side of the socket. There is no authentication and the response is "
                    "authoritative, so an unauthenticated attacker can map exactly which OS account each network "
                    "service runs as — learning, for instance, that one daemon runs as `root` while another runs as a "
                    "low-privileged service user. The protocol was designed for a high-trust era and treats the "
                    "owning username as non-sensitive, but on a modern host that mapping is precisely the "
                    "reconnaissance needed to distinguish high-value targets, confirm whether a service runs with "
                    "dangerous privileges, and choose which accounts to attack. Some implementations additionally "
                    "leak the real login name for interactive connections, tying observed network activity back to "
                    "specific users."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=3.7,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the service: `nmap -p {svc.port} -sV {svc.ip}` "
                    "identifies a genuine ident/auth daemon rather than a `tcpwrapped` or unrelated listener on 113.",
                    f"Open a TCP connection to another running service on the host, e.g. "
                    f"`nc {svc.ip} 22`, and note the two ports that define it: the server port (22) and your ephemeral client (source) port.",
                    f"Ask ident who owns that connection: `echo '<server-port>, <client-port>' | nc {svc.ip} 113` (substituting the pair from the previous step).",
                    "Observe a reply of the form `<server-port>, <client-port> : USERID : UNIX : <username>`, in "
                    "which `<username>` is the local account owning the service-side socket — confirming the disclosure.",
                    f"Alternatively let nmap correlate it automatically: `nmap -p22,113 --script auth-owners {svc.ip}` annotates each open service with its owning user.",
                ],
                impact=(
                    "Ident hands an unauthenticated attacker a precise map of which OS account backs each exposed "
                    "service, turning an anonymous port list into a privilege-aware target list. Learning that a "
                    "service runs as `root` marks it as a high-value exploitation target whose compromise yields "
                    "immediate full control, while identifying dedicated service accounts reveals naming conventions "
                    "and hints at where weak or reused service-account credentials may unlock lateral movement. On "
                    "multi-user or bastion hosts, ident can further attribute connections to specific interactive "
                    "users, helping an attacker profile administrators and correlate activity. On its own the leak is "
                    "low-severity, but it consistently accelerates and focuses the attacks that follow."),
                remediation=(
                    "Disable the ident/auth daemon unless a specific legacy application (some IRC networks and older "
                    "SMTP/MTA configurations) genuinely requires it: remove its `inetd`/`xinetd` entry or mask the "
                    "systemd socket, then confirm TCP 113 no longer listens with `ss -lnt`. Where a dependency is "
                    "real, configure the daemon to return opaque, encrypted, or randomised tokens instead of real "
                    "usernames — for example `oidentd` with masquerading/`-o` options or `pidentd`'s ENCRYPT mode — so "
                    "responses cannot be tied to actual accounts. Restrict access with a host firewall so only the "
                    "specific remote systems that legitimately consult ident can reach port 113, and drop everything "
                    "else. As defence in depth, ensure no network service runs as `root` unnecessarily, so that even "
                    "a leaked mapping reveals only least-privileged accounts."),
                evidence=self.grab(out, f"{svc.port}/tcp") or out[:400],
                references=[
                    "https://nmap.org/nsedoc/scripts/auth-owners.html",
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://www.rfc-editor.org/rfc/rfc1413",
                ],
            ))

        if not findings:
            self.log(f"{loc} ident: no issues detected")
        return findings


class X11Module(BaseModule):
    name = "x11"
    ports = [6000, 6001]
    proto = "tcp"
    service_hints = ["x11"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; x11-access check skipped")
            return findings

        out = self.nmap(svc, scripts="x11-access").out
        display = svc.port - 6000  # 6000 -> :0, 6001 -> :1

        # Only emit when the x11-access NSE confirms the server grants access.
        if re.search(r"X server access is granted", out, re.I):
            findings.append(self.finding(
                svc,
                title="X11 Server Open Access (No Authentication)",
                description=(
                    f"The X11 display server on TCP {svc.port} (display :{display}) accepts network clients with no "
                    "authentication: the nmap `x11-access` probe connected and was granted access, which means the "
                    "server's access control is disabled. X11 is a network-transparent windowing protocol in which "
                    "every connected client shares one flat, unsegmented session — there is no per-client sandbox, so "
                    "a client that completes the connection handshake holds the same capabilities as the local "
                    "desktop. Open access is almost always caused by an `xhost +` (which disables the host-based ACL "
                    "for all comers) or by the server listening on TCP without enforcing MIT-MAGIC-COOKIE-1 cookie "
                    "authentication. Once attached, a client can read every window with `XGetImage` (full-screen "
                    "screenshots of whatever the user is viewing — email, documents, an open password manager), "
                    "register for RECORD/`XSelectInput` events to log every keystroke including typed passwords, read "
                    "and overwrite the clipboard, and synthesise keyboard and mouse events with `XTEST` to drive the "
                    "session and launch programs as the logged-in user. In effect an unauthenticated network attacker "
                    "gains the same control over the graphical session as the person sitting at the console. This "
                    "check only confirms that access is granted; it deliberately does not capture screen contents or "
                    "keystrokes or inject any input."),
                cwe="CWE-284: Improper Access Control",
                cvss_score=8.1,
                cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                steps=[
                    f"Confirm the port is open and fingerprinted as X11: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Run the access-control check: `nmap -p {svc.port} --script x11-access {svc.ip}`.",
                    "Observe the script report `X server access is granted`, meaning the server accepted an "
                    "unauthenticated connection and its ACL is effectively open.",
                    f"Confirm connectivity non-intrusively (read-only): "
                    f"`xdpyinfo -display {svc.ip}:{display}` returns the server vendor, screen dimensions, and extension list, proving a full client session was established with no cookie or authorisation.",
                    "Do NOT capture keystrokes or screenshots or inject synthetic input against the target; the "
                    "granted-access result and the successful `xdpyinfo` handshake already demonstrate the exposure "
                    "without touching the user's data or session.",
                ],
                impact=(
                    "An attacker on a reachable network segment gains complete, real-time control of the victim's "
                    "interactive desktop. They can screenshot whatever the user is viewing — internal applications, "
                    "source code, email, credentials displayed in a password manager — and key-log everything typed, "
                    "harvesting passwords and MFA codes as they are entered into other systems. With `XTEST` input "
                    "injection they can drive the session directly: open a terminal and run commands as the logged-in "
                    "user, exfiltrate files, or pivot to systems the user is already authenticated to. When the "
                    "exposed session belongs to an administrator or a jump host this single flaw escalates to broad "
                    "compromise, and because it operates entirely within an already-authenticated desktop it "
                    "sidesteps many endpoint and authentication controls."),
                remediation=(
                    "Turn X11 access control back on and keep it on. Never run `xhost +`; if host-based ACLs are "
                    "used, scope them to explicit hosts with `xhost +si:localuser:<name>` or specific addresses "
                    "rather than the wildcard, and prefer cookie-based authentication (MIT-MAGIC-COOKIE-1 managed via "
                    "`xauth`) so only clients holding the per-session cookie can connect. Stop the server from "
                    "listening on the network at all by starting it with `-nolisten tcp` (set `DisallowTCP=true` in "
                    "your display manager — e.g. GDM's `/etc/gdm/custom.conf` — or the equivalent Xorg "
                    "`ServerArguments`), which removes the remote attack surface entirely. For legitimate remote GUI "
                    "needs, tunnel X11 over SSH (`ssh -X`/`-Y`) or use a VNC/RDP gateway with its own authentication, "
                    "and block TCP 6000-6063 at the host and network firewall so stray X servers cannot be reached. "
                    "Monitor for inbound connections to the 6000-range from unexpected hosts as a detection "
                    "backstop."),
                evidence=self.grab(out, "x11-access") or self.grab(out, "X server access"),
                references=[
                    "https://nmap.org/nsedoc/scripts/x11-access.html",
                    "https://cwe.mitre.org/data/definitions/284.html",
                    "https://www.x.org/releases/current/doc/man/man1/Xsecurity.1.xhtml",
                ],
            ))

        if not findings:
            self.log(f"{loc} x11: no issues detected")
        return findings
