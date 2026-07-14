"""NFS / rpcbind (111 + 2049) service checks.

Enumeration is listing-only: `showmount -e` and the safe nmap NSE scripts
(nfs-showmount, nfs-ls, nfs-statfs, rpcinfo) query the portmapper/mountd and
read directory listings. This module never mounts and writes to a share.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule


class NFSModule(BaseModule):
    name = "nfs"
    ports = [111, 2049]
    proto = "tcp"
    service_hints = ["rpcbind", "nfs", "nfs_acl"]

    # Safe, detection-only NSE: portmapper dump + export list + read-only listing/stat.
    NSE = "rpcinfo,nfs-showmount,nfs-ls,nfs-statfs"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"

        if not self.have("nmap") and not self.have("showmount"):
            self.note(svc, "neither nmap nor showmount installed; NFS checks skipped")
            return findings

        # 1) showmount -e queries rpcbind/mountd (port 111) for the export list.
        show = ""
        if self.have("showmount"):
            show = self.sh(["showmount", "-e", svc.ip], timeout=90).out
        else:
            self.note(svc, "showmount not installed; relying on nmap nfs-showmount NSE")

        # 2) nmap safe NSE for exports, read-only listing, statfs and rpcinfo.
        nse = ""
        if self.have("nmap"):
            nse = self.nmap(svc, scripts=self.NSE).out

        combined = show + "\n" + nse

        # --- 1) NFS exports world-readable / exposed --------------------------
        # Parse export lines: "<path>  <client-list>" from showmount and nfs-showmount.
        export_lines = re.findall(r"^[|_ ]*(/\S+)\s+(\S.*?)\s*$", combined, re.M)
        world_open = []
        restricted = []
        for path, clients in export_lines:
            cl = clients.strip()
            # Split the client list into individual tokens; an export is world-open
            # only if a token is the bare wildcard, "(everyone)", or the 0.0.0.0/0
            # default route. A specific subnet like 10.0.0.0/8 must NOT match.
            tokens = [t for t in re.split(r"[,\s]+", cl) if t]
            open_tokens = [t for t in tokens
                           if t == "*" or t.lower() == "(everyone)" or t == "0.0.0.0/0"]
            if open_tokens:
                world_open.append(f"{path} {cl}")
            else:
                restricted.append(f"{path} {cl}")

        no_root_squash = "no_root_squash" in combined.lower()

        if world_open:
            evidence = self.grab(combined, "Export list") or "\n".join(world_open)[:900]
            if no_root_squash:
                evidence = (self.grab(combined, "no_root_squash") or evidence)[:900]
            findings.append(self.finding(
                svc,
                title="NFS Export World-Readable / Exposed",
                description=(
                    "This host runs an NFS server (RFC 1813 NFSv3 / RFC 7530 NFSv4) whose mount "
                    "daemon advertises one or more exported filesystems with no host-based access "
                    "control — the client field in `/etc/exports` is the bare wildcard `*`, "
                    "`(everyone)`, or the `0.0.0.0/0` default route rather than a specific host or "
                    "subnet. NFS's native trust model is weak by design: under AUTH_SYS (the "
                    "default security flavour) the server simply believes whatever UID/GID the "
                    "client stamps into each RPC call, so once a share is mountable there is no "
                    "further password, key, or challenge. Because the export is unrestricted, any "
                    "unauthenticated host that can reach mountd/nfsd can send a MOUNT request, "
                    "receive a file handle, and read the entire directory tree. On a flat internal "
                    "network that means an attacker workstation, a compromised server, or a rogue "
                    "device on the VLAN can silently pull the full contents of the share. The "
                    "affected exports are: "
                    + "; ".join(world_open[:8])
                    + (". Critically, at least one export carries `no_root_squash`, which disables "
                       "the default remapping of client UID 0 to the unprivileged `nobody` account "
                       "— a client mounting the share and operating as UID 0 is therefore treated "
                       "as genuine root on the exported filesystem, free to write root-owned "
                       "setuid binaries, overwrite `authorized_keys`, or drop cron payloads and "
                       "thereby escalate to full root on the NFS host." if no_root_squash else ".")),
                cwe="CWE-732: Incorrect Permission Assignment for Critical Resource",
                cvss_score=9.1 if no_root_squash else 7.5,
                cvss_vector=("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" if no_root_squash
                             else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                steps=[
                    f"Confirm the service is reachable and fingerprint it: "
                    f"`nmap -p {svc.port} -sV {svc.ip}`; a banner reporting `nfs`/`rpcbind` "
                    "confirms an NFS server is listening.",
                    f"Enumerate the export table: `showmount -e {svc.ip}` "
                    f"(or `nmap -p {svc.port} --script nfs-showmount {svc.ip}`).",
                    "In the output, observe at least one export whose client column is `*`, "
                    "`(everyone)`, or `0.0.0.0/0` rather than a specific host or CIDR — that is "
                    "the world-open export.",
                    f"Prove read access non-destructively: "
                    f"`nmap -p {svc.port} --script nfs-ls,nfs-statfs {svc.ip}` walks the directory "
                    "tree and reports free/used blocks without ever writing, confirming the share "
                    "is mountable and readable by an anonymous client.",
                    "Gauge blast radius from the listing alone — note whether the tree holds home "
                    "directories, backups, source code, database dumps, or `.ssh`/config files — "
                    "without copying any data off the host.",
                    "Do NOT mount and write to the share; record the exposed export path and its "
                    "client specification as evidence."
                    + (" Because `no_root_squash` is set, additionally flag that a client mounting "
                       "as UID 0 gains root-level write access, which raises this from data "
                       "disclosure to host compromise." if no_root_squash else ""),
                ],
                impact=(
                    "Any host on the network can mount this export and exfiltrate its full "
                    "contents, so the exposure is bounded only by what lives on the share — "
                    "commonly home directories, application source, database and VM backups, "
                    "private keys, and configuration files with embedded credentials. Secrets "
                    "harvested this way (SSH keys, `.pgpass`, cloud tokens, service-account "
                    "passwords) are frequently valid elsewhere, turning one readable share into "
                    "credential material for lateral movement across the estate. Even with no "
                    "write access, a full-fidelity copy of backups or user home directories is "
                    "typically a reportable data breach on its own."
                    + (" With `no_root_squash` the impact escalates from read to full host "
                       "takeover: the attacker mounts as UID 0, writes a root-owned setuid-root "
                       "binary or drops a key into `/root/.ssh/authorized_keys` and a payload into "
                       "`cron.d`, then executes it to gain root on the NFS server and pivot deeper "
                       "into the internal network." if no_root_squash else "")),
                remediation=(
                    "Rewrite each entry in `/etc/exports` so the client field names specific "
                    "trusted hosts or CIDR subnets (e.g. `/srv/data 10.20.0.0/24(ro,root_squash,"
                    "sec=krb5p)`) and never `*`, and export read-only (`ro`) wherever write access "
                    "is not a hard requirement. Ensure `root_squash` (the default) is present and "
                    "strip every `no_root_squash`; add `all_squash` with an unprivileged "
                    "`anonuid`/`anongid` on shares that do not need per-user identity. Migrate to "
                    "NFSv4.1+ and require Kerberos with `sec=krb5p` so mounts are authenticated and "
                    "the traffic is integrity-protected and encrypted rather than trusting client "
                    "IP addresses under AUTH_SYS. As defense in depth, firewall rpcbind, mountd, "
                    "nfsd and statd to management networks, run `exportfs -ra` after every change, "
                    "and monitor mountd logs for MOUNT requests from unexpected source addresses."),
                evidence=evidence,
                references=[
                    "https://cwe.mitre.org/data/definitions/732.html",
                    "https://nmap.org/nsedoc/scripts/nfs-showmount.html",
                    "https://man7.org/linux/man-pages/man5/exports.5.html",
                ],
            ))
        elif restricted:
            self.note(svc, "NFS exports present but host-restricted: "
                           + "; ".join(restricted[:5]))

        # --- 2) rpcbind information disclosure (rpcinfo) ----------------------
        # rpcinfo/nmap-rpcinfo dumps registered RPC programs (portmapper, nfs,
        # mountd, nlockmgr, status) and their ports.
        rpc = combined
        if svc.port == 111 and self.have("rpcinfo"):
            rpc = combined + "\n" + self.sh(["rpcinfo", "-p", svc.ip], timeout=60).out

        if re.search(r"\b(100000|portmapper|rpcbind|mountd|nlockmgr|100003|nfs)\b", rpc, re.I) \
                and re.search(r"program|portmapper|rpcbind|mountd|nlockmgr|rpcinfo", rpc, re.I):
            findings.append(self.finding(
                svc,
                title="rpcbind / Portmapper Information Disclosure",
                description=(
                    "rpcbind (formerly the portmapper, RPC program 100000) runs on TCP and UDP "
                    "port 111 and acts as the directory service for ONC RPC (RFC 1833): it maps "
                    "each registered RPC program number and version to the dynamic port its daemon "
                    "currently listens on. This server answers a DUMP (PMAPPROC_DUMP) call from "
                    "any unauthenticated client, returning the full registration table — "
                    "portmapper itself, nfs (100003), mountd (100005), nlockmgr (100021) and "
                    "status/statd (100024) — with each program's versions, transports (tcp/udp) "
                    "and live ports. rpcbind was never designed to authenticate these queries, so "
                    "the enumeration is available to anyone who can reach port 111. For an attacker "
                    "it is a free, precise map of the RPC attack surface: it confirms an NFS stack "
                    "is present, reveals exactly which ports mountd and the lock/status daemons "
                    "occupy (defeating any attempt to hide them on non-default ports), and pins "
                    "down versions to correlate against known CVEs. Over UDP the same service can "
                    "additionally be coerced into acting as a reflection and amplification vector "
                    "in spoofed-source DDoS campaigns."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Dump the RPC registration table: `rpcinfo -p {svc.ip}` "
                    f"(or `nmap -p 111 --script rpcinfo {svc.ip}`).",
                    "In the response, observe the table of registered programs — `100000 "
                    "portmapper`, `100003 nfs`, `100005 mountd`, `100021 nlockmgr`, `100024 "
                    "status` — each row showing its program version, `tcp`/`udp` transport and the "
                    "live port it is bound to.",
                    "Confirm the query required no authentication: the full table is returned on "
                    "the first request with no credential, key or challenge exchange.",
                    "Cross-reference the disclosed program versions against public advisories "
                    "(mountd, rpc.statd and nlockmgr all have historical CVEs) to judge which "
                    "registered services are exploitable.",
                    "Note that the presence of `mountd`/`nfs` entries confirms a live NFS server "
                    "and hands you the exact mountd port to feed into export enumeration "
                    "(`showmount -e` / `nfs-showmount`), even if it was relocated off its default "
                    "port.",
                ],
                impact=(
                    "On its own this is an information leak, but it materially accelerates every "
                    "subsequent attack on the host. The dumped table tells an attacker exactly "
                    "which RPC daemons are running, their versions and their current ports, so "
                    "they can jump straight to export enumeration, target version-specific "
                    "mountd/statd/nlockmgr vulnerabilities, and locate services an administrator "
                    "tried to hide by relocating them off default ports. Because rpcbind also "
                    "answers over UDP, the same service can be recruited as a reflection-and-"
                    "amplification vector to fire spoofed-source DDoS traffic at third parties, "
                    "implicating the organisation's own IP space. Combined with an exposed export "
                    "this reconnaissance is typically the first link in a chain that ends in bulk "
                    "data theft or, where `no_root_squash` is present, root compromise of the NFS "
                    "host."),
                remediation=(
                    "Firewall ONC RPC end to end: restrict TCP/UDP 111 (rpcbind), 2049 (nfsd) and "
                    "the mountd/statd/lockd ports to trusted management and NFS-client networks "
                    "with host firewalls (`firewalld`/`nftables`/`iptables`) and network ACLs, and "
                    "drop port 111 everywhere else. Pin mountd, statd and lockd to fixed ports "
                    "(via `/etc/nfs.conf` or `/etc/sysconfig/nfs`: `RPCMOUNTDOPTS`, `STATDARG`, "
                    "`LOCKD_TCPPORT`/`LOCKD_UDPPORT`) so the firewall rules stay deterministic. "
                    "Better still, migrate to NFSv4, which multiplexes everything over port 2049 "
                    "and does not need rpcbind at all — then disable and mask the "
                    "`rpcbind.service` and `rpcbind.socket` units on hosts that no longer require "
                    "it. On any host that neither exports nor consumes RPC/NFS, remove the rpcbind "
                    "package outright, and monitor for DUMP queries arriving from unexpected "
                    "source addresses."),
                evidence=(self.grab(rpc, "program", 700) or self.grab(rpc, "rpcinfo", 700)
                          or self.grab(rpc, "portmapper", 700) or rpc[:600]),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://nmap.org/nsedoc/scripts/rpcinfo.html",
                    "https://man7.org/linux/man-pages/man8/rpcbind.8.html",
                ],
            ))

        if not findings:
            self.log(f"{loc} nfs: no issues detected")
        return findings
