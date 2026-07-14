"""File-transfer / file-sharing service checks: rsync (873/tcp),
TFTP (69/udp) and AFP (548/tcp).

All checks are detection/validation only. Enumeration is listing-only:
rsync module listing, tftp-enum reads of a built-in list of common filenames,
and the safe AFP NSE scripts (server-info, share listing, read-only ls). None
of these modules write to, modify or delete anything on the target.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule


# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #
def _grab(text: str, marker: str, span: int = 700) -> str:
    """Return a slice of tool output around a marker for evidence."""
    idx = text.lower().find(marker.lower())
    if idx == -1:
        return ""
    return text[max(0, idx - 40): idx + span].strip()


def _nse_block(out: str, marker: str) -> List[str]:
    """Return the stripped continuation lines of an nmap NSE script block.

    Captures the `|`/`|_`-prefixed lines that follow a script's header line
    (the one containing `marker`) and stops at the first line that is not part
    of the block or that starts a different NSE script.
    """
    block: List[str] = []
    capturing = False
    for ln in out.splitlines():
        if not capturing:
            if marker.lower() in ln.lower():
                capturing = True
            continue
        stripped = ln.strip()
        if not stripped.startswith("|"):
            break
        content = stripped.lstrip("|_ ").rstrip()
        # A new single-token NSE script header (e.g. "afp-showmount:") ends the
        # current block; field lines like "Server Name: x" contain a space and
        # are kept.
        if (content.lower() != marker.lower()
                and re.match(r"^[a-z0-9][a-z0-9._-]*:\s*$", content, re.I)):
            break
        if content:
            block.append(content)
    return block


# --------------------------------------------------------------------------- #
# rsync (873/tcp)
# --------------------------------------------------------------------------- #
class RsyncModule(BaseModule):
    name = "rsync"
    ports = [873]
    proto = "tcp"
    service_hints = ["rsync"]

    NSE = "rsync-list-modules"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"

        if not self.have("nmap") and not self.have("rsync"):
            self.note(svc, "neither nmap nor rsync installed; rsync checks skipped")
            return findings

        out = ""
        if self.have("nmap"):
            out = self.nmap(svc, scripts=self.NSE).out
        else:
            self.note(svc, "nmap not installed; relying on rsync client for module listing")

        # Supplement with a read-only module listing from the rsync client.
        cli = ""
        if self.have("rsync"):
            # Trailing slash with no module = list modules only; never a real path.
            cli = self.sh(["rsync", "--contimeout=10", "--timeout=15",
                           f"rsync://{svc.ip}:{svc.port}/"], timeout=60).out

        modules = self._modules_from_nmap(out) + self._modules_from_cli(cli)
        modules = list(dict.fromkeys(modules))  # dedupe, keep order

        if modules:
            listed = ", ".join(modules[:12])
            findings.append(self.finding(
                svc,
                title="Rsync Anonymous Module Access",
                description=(
                    "This host runs a standalone rsync daemon on TCP 873 speaking the native "
                    "rsync wire protocol (rsync:// URLs, not rsync tunnelled over SSH), and it "
                    "advertises one or more modules — named export points defined in "
                    "`rsyncd.conf` — to any client that connects. Because the matching module "
                    "stanzas set no `auth users`/`secrets file`, the daemon completes module "
                    "negotiation and grants file access without ever challenging for a username "
                    "or password. The 873/tcp protocol is also entirely cleartext, so module "
                    "contents and session traffic cross the LAN unencrypted and can be captured "
                    "by any host able to sniff the segment. An attacker anywhere on the internal "
                    "network can therefore list every exposed module and recursively read its "
                    "files with a single client command, with no credentials and no prior "
                    "foothold. Modules exposed: "
                    + listed + "."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm and fingerprint the service: `nmap -p {svc.port} -sV {svc.ip}`; a "
                    f"banner reporting `rsyncd` and a protocol version confirms a native rsync "
                    f"daemon rather than rsync tunnelled over SSH.",
                    f"Enumerate the exported modules: `nmap -p {svc.port} --script "
                    f"rsync-list-modules {svc.ip}` (or directly with `rsync "
                    f"rsync://{svc.ip}:{svc.port}/`).",
                    "Observe one or more module names returned with no username/password prompt, "
                    "which confirms the daemon serves exports anonymously.",
                    f"Gauge read access non-destructively by listing a module's top level: "
                    f"`rsync --list-only rsync://{svc.ip}:{svc.port}/<module>/`; a returned file "
                    f"and directory tree confirms anonymous read.",
                    "Gauge blast radius by reading only directory and file names (never file "
                    "bodies) to spot sensitive content such as backups, `.ssh` keys, `.env` "
                    "files or database dumps in the exposed module.",
                    "Do NOT copy, modify or delete files; record the exposed module names and "
                    "report the exposure.",
                ],
                impact=(
                    "An unauthenticated attacker on any reachable segment can recursively pull "
                    "the full contents of every anonymously readable module, which on rsync "
                    "servers very often means backup trees, application source, database dumps, "
                    "user home directories and the `rsyncd.conf`/credential files staged for "
                    "replication. SSH keys, `.env` files, connection strings or password hashes "
                    "harvested from those trees are immediately reusable to authenticate to "
                    "other hosts, so a single open module frequently becomes the entry point for "
                    "wider network compromise. Where a module also sets `read only = false` with "
                    "no `auth users`, the same anonymous access allows overwriting files that "
                    "downstream systems consume — poisoning a code or artifact mirror, or a "
                    "config other hosts pull — turning read exposure into a supply-chain "
                    "foothold. Because the protocol is cleartext, even authenticated modules "
                    "leak their transferred data to anyone able to passively capture the "
                    "session."),
                remediation=(
                    "In `rsyncd.conf`, gate every module behind `auth users = <account>` plus a "
                    "root-owned, mode-600 `secrets file`, and constrain source addresses with "
                    "`hosts allow`/`hosts deny` so only the intended replication peers connect. "
                    "Set `read only = yes` on any module clients only pull from, and `list = no` "
                    "to suppress module enumeration where a listing is unnecessary. Firewall TCP "
                    "873 to the specific management/backup hosts, or retire the standalone daemon "
                    "entirely and run rsync over SSH (`rsync -e ssh`) so transport is encrypted "
                    "and authentication is handled by the SSH layer. As defence in depth, run "
                    "the daemon as an unprivileged user with `use chroot = yes`, and log/alert "
                    "on connections from unexpected source addresses to catch anonymous "
                    "enumeration."),
                evidence=(_grab(out, "rsync-list-modules") or cli[:600] or listed),
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://nmap.org/nsedoc/scripts/rsync-list-modules.html",
                    "https://download.samba.org/pub/rsync/rsyncd.conf.5",
                ],
            ))

        if not findings:
            self.log(f"{loc} rsync: no issues detected")
        return findings

    @staticmethod
    def _modules_from_nmap(out: str) -> List[str]:
        mods = []
        for line in _nse_block(out, "rsync-list-modules"):
            low = line.lower()
            if "error" in low or line.startswith("@") or "rsync-list-modules" in low:
                continue
            tok = line.split()[0] if line.split() else ""
            if re.match(r"^[A-Za-z0-9._-]+$", tok):
                mods.append(tok)
        return mods

    @staticmethod
    def _modules_from_cli(text: str) -> List[str]:
        mods = []
        for ln in text.splitlines():
            s = ln.strip()
            if not s or s.startswith("@") or "error" in s.lower() or "failed" in s.lower():
                continue
            tok = s.split()[0]
            if re.match(r"^[A-Za-z0-9._-]+$", tok):
                mods.append(tok)
        return mods


# --------------------------------------------------------------------------- #
# TFTP (69/udp)
# --------------------------------------------------------------------------- #
class TFTPModule(BaseModule):
    name = "tftp"
    ports = [69]
    proto = "udp"
    service_hints = ["tftp"]

    NSE = "tftp-enum"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"

        if not self.have("nmap"):
            self.note(svc, "nmap not installed; TFTP checks skipped")
            return findings

        out = self.nmap(svc, scripts=self.NSE).out

        # Files that tftp-enum was able to read from its built-in filename list.
        enum_files = [s.replace("Found file", "").strip()
                      for s in _nse_block(out, "tftp-enum") if "/" in s]
        # A strictly "open" state (not "open|filtered") means the host answered.
        open_confirmed = bool(re.search(r"69/udp\s+open(?!\|)", out))

        if enum_files or open_confirmed:
            got_files = bool(enum_files)
            findings.append(self.finding(
                svc,
                title="TFTP Service Exposed (Unauthenticated File Transfer)",
                description=(
                    "This host runs a TFTP server (Trivial File Transfer Protocol, RFC 1350) "
                    "reachable on UDP 69. TFTP was designed for constrained bootstrap scenarios "
                    "and deliberately omits any notion of accounts, passwords or transport "
                    "encryption: a client sends a Read Request (RRQ) naming a file and the "
                    "server streams it back over UDP with no challenge whatsoever. The protocol "
                    "has no directory-browsing command, so exposure hinges on knowing or "
                    "guessing file names — but the conventional names for firmware, boot loaders "
                    "and device configs form a small, well-known set, so that offers little real "
                    "protection. "
                    + ("Enumeration confirmed live anonymous read access by retrieving these "
                       "known files with no credentials, over the cleartext protocol: "
                       + ", ".join(enum_files[:12]) + "."
                       if got_files else
                       "The service answered TFTP requests but none of the common "
                       "bootstrap/config names on the built-in wordlist were present; even so, "
                       "because the protocol performs no authentication, any file whose exact "
                       "path an attacker knows or can guess (device configs, firmware images, "
                       "backups) is readable on demand.")),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the UDP service genuinely answers rather than showing "
                    f"`open|filtered`: `nmap -sU -p {svc.port} -sV {svc.ip}`; a returned TFTP "
                    f"version means the host is really serving, not just a non-responding port.",
                    f"Enumerate readable files against the built-in filename list: "
                    f"`nmap -sU -p {svc.port} --script tftp-enum {svc.ip}`.",
                    "Observe that files are returned with no username or password requested "
                    + ("(the script lists the retrievable filenames)." if got_files
                       else "(TFTP performs no authentication)."),
                    f"Verify a single read manually and non-destructively: "
                    f"`tftp {svc.ip} -c get <known-filename>` and confirm the file transfers "
                    f"with no login step (do not use `put`).",
                    "Gauge blast radius with read-only requests for other well-known bootstrap "
                    "names (e.g. `pxelinux.0`, `startup-config`, vendor device-config "
                    "filenames) to see what categories of data are exposed — reading only, "
                    "never writing.",
                    "Do NOT upload or overwrite files; note the exposure and report it.",
                ],
                impact=(
                    "TFTP is the workhorse for serving device firmware, PXE boot images "
                    "(`pxelinux.0`, kernels, initrds) and the running/startup configurations of "
                    "routers, switches, firewalls and IP phones, so an anonymous read primitive "
                    "here typically exposes exactly the files that hold secrets. Network-device "
                    "configs routinely embed SNMP community strings, RADIUS/TACACS+ keys, VPN "
                    "pre-shared keys, enable/`secret` password hashes and SSH keys — material "
                    "that lets an attacker log into the very infrastructure that segments the "
                    "network and pivot laterally at will. Where the TFTP root is writable (also "
                    "unauthenticated), an attacker could stage a malicious boot image or altered "
                    "device config that is later fetched during provisioning, escalating from "
                    "disclosure to persistent control of network hardware. Even absent secrets, "
                    "the harvested topology and version data sharpen follow-on attacks against "
                    "the surrounding estate."),
                remediation=(
                    "Disable TFTP wherever it is not strictly required — most modern "
                    "provisioning can use authenticated, encrypted transports instead. Where "
                    "PXE/device provisioning genuinely needs it, bind the daemon to the "
                    "provisioning VLAN only and restrict UDP 69 with firewall/ACL rules to the "
                    "specific TFTP clients, run it strictly read-only (e.g. `in.tftpd --secure` "
                    "without `--create`, or the equivalent no-create/read-only option for your "
                    "daemon), and chroot/jail the TFTP root (`in.tftpd -s /srv/tftp`) so it "
                    "holds only non-sensitive boot artifacts. Never place device-config backups, "
                    "credentials or secret-bearing firmware under the TFTP root; move those to "
                    "authenticated SFTP/SCP/HTTPS. Monitor and alert on RRQ/WRQ requests from "
                    "unexpected source addresses, and prefer signed/secured boot (e.g. "
                    "HTTPS-based provisioning) to prevent tampering with fetched images."),
                evidence=(_grab(out, "tftp-enum") or _grab(out, "69/udp")),
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://nmap.org/nsedoc/scripts/tftp-enum.html",
                    "https://www.rfc-editor.org/rfc/rfc1350",
                ],
            ))

        if not findings:
            self.log(f"{loc} tftp: no issues detected")
        return findings


# --------------------------------------------------------------------------- #
# AFP - Apple Filing Protocol (548/tcp)
# --------------------------------------------------------------------------- #
class AFPModule(BaseModule):
    name = "afp"
    ports = [548]
    proto = "tcp"
    service_hints = ["afp", "afpovertcp"]

    # Safe, detection-only NSE: server info + share listing + read-only ls.
    NSE = "afp-serverinfo,afp-showmount,afp-ls"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"

        if not self.have("nmap"):
            self.note(svc, "nmap not installed; AFP checks skipped")
            return findings

        out = self.nmap(svc, scripts=self.NSE).out

        # Server info disclosure (machine type, AFP versions, UAMs, signature...).
        si_hit = ("afp-serverinfo" in out.lower() and bool(re.search(
            r"AFP Versions|Server Signature|Machine Type|\bUAMs\b|Server Name|Network Addresses",
            out, re.I)))

        # Volumes/shares visible to the anonymous (guest) context via showmount.
        shares = [s for s in _nse_block(out, "afp-showmount")
                  if s.lower() not in ("volumes",)
                  and "acls" not in s.lower()
                  and "error" not in s.lower()
                  and "no volumes" not in s.lower()
                  and not re.match(r"^[a-z ]+:", s.lower())]  # drop ACL field lines
        # File listings returned by afp-ls (guest read access to share contents).
        ls_hit = [s for s in _nse_block(out, "afp-ls")
                  if ("error" not in s.lower() and s.lower() != "volumes"
                      and (re.search(r"\d{4}-\d\d-\d\d", s) or "/" in s
                           or re.search(r"\bbytes\b", s, re.I)))]

        anon_access = bool(shares) or bool(ls_hit)

        if si_hit or anon_access:
            if anon_access:
                detail = shares[:12] if shares else ls_hit[:12]
                desc = (
                    "The AFP (Apple Filing Protocol) service on TCP 548 — the Mac file-sharing "
                    "protocol served here by Netatalk or macOS File Sharing — accepts an "
                    "unauthenticated guest session and discloses volume information to it. AFP "
                    "sessions authenticate through User Authentication Modules (UAMs); guest "
                    "listings show the No User Authent module (`uams_guest.so`) is enabled, so a "
                    "client supplying no username or password is treated as a valid guest. "
                    "Anonymous share enumeration returned: " + ", ".join(detail) + ". "
                    "Because these volumes are already visible to the guest context, any host on "
                    "the network can list them and, in the common case where the volumes grant "
                    "guest access, recursively read their contents without credentials.")
                cvss_score = 7.5
                cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                impact = (
                    "Anonymous guest access to AFP volumes lets any host on the network browse "
                    "and read whatever those volumes contain — most damagingly user home "
                    "directories and Time Machine backups, which capture entire system images "
                    "including Keychains, browser data, SSH keys, saved credentials and business "
                    "documents. Recovering a user's data from a Time Machine share can directly "
                    "yield reusable passwords and tokens, turning a file-share exposure into "
                    "account takeover and lateral movement across the estate. The afp-serverinfo "
                    "metadata gathered alongside the listing (UAMs, versions, signature) helps "
                    "the attacker target the weakest authentication path for any non-guest "
                    "volumes and correlate this host across interfaces. Because AFP here needs "
                    "no credentials, all of this is reachable by an unauthenticated attacker "
                    "with only network access to TCP 548.")
            else:
                desc = (
                    "The AFP (Apple Filing Protocol) service on TCP 548 answers unauthenticated "
                    "afp-serverinfo requests, returning a rich pre-login banner: the server name "
                    "and machine type, the exact AFP protocol versions supported, the list of "
                    "User Authentication Modules (UAMs) it offers, the 16-byte server signature "
                    "and the server's network addresses. AFP hands this metadata to clients "
                    "before login so they can negotiate a session, but exposing it to anonymous "
                    "scanners is an information-disclosure weakness. The advertised UAM list is "
                    "the most useful part to an attacker: it reveals whether weak or legacy "
                    "modules such as cleartext (`uams_clrtxt.so`) or guest (`uams_guest.so`) "
                    "authentication are enabled, letting them target the weakest method rather "
                    "than the strongest. The server signature and addresses further fingerprint "
                    "the host and can correlate it across interfaces. None of this requires "
                    "credentials, so it is available to any host that can reach the port.")
                cvss_score = 5.3
                cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
                impact = (
                    "The disclosed metadata gives an attacker a precise fingerprint of the file "
                    "server — machine type, AFP versions, server signature and network "
                    "addresses — that streamlines host identification and correlation across "
                    "interfaces without touching authenticated functionality. More usefully, "
                    "the advertised UAM list tells the attacker exactly which authentication "
                    "methods are accepted, so they can steer toward the weakest one (for example "
                    "cleartext or guest) or focus a credential-guessing campaign on the module "
                    "most likely to succeed. On legacy or misconfigured deployments this "
                    "reconnaissance is the setup step preceding an authentication downgrade or "
                    "brute-force attempt against user accounts on the share. On its own it is an "
                    "information leak, but it materially lowers the cost and raises the success "
                    "rate of the follow-on attack that reaches the volume data.")

            findings.append(self.finding(
                svc,
                title="AFP Shares / Server Info Disclosure",
                description=desc,
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=cvss_score,
                cvss_vector=cvss_vector,
                steps=[
                    f"Confirm and fingerprint the service: `nmap -p {svc.port} -sV {svc.ip}`; a "
                    f"banner of `AFP`/`afpovertcp` confirms Apple Filing Protocol on this port.",
                    f"Recover the pre-login server info: "
                    f"`nmap -p {svc.port} --script afp-serverinfo {svc.ip}`, and note the "
                    f"advertised UAM list — entries such as `No User Authent` or `Cleartext "
                    f"Passwrd` indicate guest/cleartext auth is enabled.",
                    f"Enumerate volumes visible without credentials: "
                    f"`nmap -p {svc.port} --script afp-showmount {svc.ip}`.",
                    "Observe server details and any volumes returned to the guest context "
                    + ("(shares were listed anonymously)." if anon_access
                       else "(server metadata was disclosed)."),
                    f"Confirm read-only listing non-destructively: "
                    f"`nmap -p {svc.port} --script afp-ls {svc.ip}` (do not write to any volume).",
                    "Gauge blast radius from the returned metadata alone — identify whether the "
                    "listed volumes are user home directories, Time Machine backups or shared "
                    "documents — without authenticating or copying any file.",
                ],
                impact=impact,
                remediation=(
                    "Disable guest/anonymous authentication on the AFP server: in Netatalk's "
                    "`afp.conf` set `uam list = uams_dhx2.so` (strong Diffie-Hellman exchange "
                    "only) and ensure `uams_guest.so` and `uams_clrtxt.so` are not loaded, and "
                    "set per-volume `options:noguest` (or `guest access = no`) so no volume "
                    "falls back to guest. Restrict TCP 548 with a host firewall/ACL to the "
                    "specific clients that need AFP, and require named, strongly-authenticated "
                    "accounts for every share. Prefer SMB (SMB3 with encryption) or SFTP over an "
                    "encrypted transport for file sharing, and on modern macOS migrate off AFP "
                    "entirely — Apple has deprecated it in favour of SMB. As defence in depth, "
                    "log AFP authentication attempts and alert on guest/cleartext logins so "
                    "anonymous access attempts are detected."),
                evidence=(_grab(out, "afp-showmount") or _grab(out, "afp-ls")
                          or _grab(out, "afp-serverinfo")),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://nmap.org/nsedoc/scripts/afp-showmount.html",
                    "https://netatalk.io/manual/en/afp.conf.5",
                ],
            ))

        if not findings:
            self.log(f"{loc} afp: no issues detected")
        return findings
