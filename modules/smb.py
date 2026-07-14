"""SMB / CIFS (139, 445) service checks."""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule

NSE = ("smb-os-discovery,smb-security-mode,smb2-security-mode,smb-enum-shares,"
       "smb-enum-sessions,smb-enum-users,smb2-capabilities,smb-protocols,"
       "smb2-time,smb-vuln-ms17-010,smb-vuln-ms08-067")


class SMBModule(BaseModule):
    name = "smb"
    ports = [445, 139]
    proto = "tcp"
    service_hints = ["microsoft-ds", "netbios-ssn", "smb", "cifs"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; SMB checks skipped")
            return findings

        r = self.nmap(svc, scripts=NSE)
        out = r.out

        # Supplement with enum4linux-ng / smbmap where available.
        e4l = ""
        if self.have("enum4linux-ng"):
            e4l = self.sh(["enum4linux-ng", "-A", "-oJ", "/dev/null", svc.ip],
                          timeout=300).out
        elif self.have("enum4linux"):
            e4l = self.sh(["enum4linux", "-a", svc.ip], timeout=300).out
        smbmap = ""
        if self.have("smbmap"):
            smbmap = self.sh(["smbmap", "-H", svc.ip, "-P", str(svc.port)], timeout=180).out

        combined = "\n".join([out, e4l, smbmap])

        # 1) MS17-010 EternalBlue -------------------------------------------
        if re.search(r"smb-vuln-ms17-010.*VULNERABLE", out, re.I | re.S) or \
                "ms17-010" in out.lower() and "VULNERABLE" in out:
            findings.append(self.finding(
                svc,
                title="MS17-010 'EternalBlue' SMB Remote Code Execution (CVE-2017-0143)",
                description=("This host exposes an SMBv1 server affected by MS17-010, the family of "
                             "memory-corruption flaws Microsoft patched in March 2017 and the same "
                             "defect weaponised by the leaked NSA 'EternalBlue' exploit. The root "
                             "cause lies in how srv.sys handles SMBv1 transaction (Trans2) requests: "
                             "a mis-cast conversion between the OS/2 FEA (extended-attribute) list "
                             "structure and its NT equivalent miscalculates a buffer size, so an "
                             "oversized SMB_COM_TRANSACTION2 secondary request writes attacker-"
                             "controlled data past the allocated non-paged pool buffer. Because that "
                             "code path is reached before authentication completes — through the "
                             "anonymous IPC$ tree connect SMBv1 permits — an unauthenticated attacker "
                             "on the network can groom the kernel pool and achieve arbitrary code "
                             "execution in kernel context, i.e. as the SYSTEM account. The exploit is "
                             "fully wormable: a compromised host can be scripted to scan and infect "
                             "every other reachable SMBv1 endpoint with no user interaction, which is "
                             "precisely how WannaCry and NotPetya spread across flat internal networks "
                             "in 2017. Presence of this flaw almost always means the host is missing "
                             "years of cumulative patches and still has SMBv1 enabled."),
                cwe="CWE-119: Improper Restriction of Operations within Memory Buffer Bounds",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Confirm the host still speaks SMBv1 with "
                    f"`nmap -p {svc.port} --script smb-protocols {svc.ip}` and note "
                    f"`SMBv1 (dangerous)` in the reported dialect list.",
                    f"Run the safe detection script: "
                    f"`nmap -p {svc.port} --script smb-vuln-ms17-010 {svc.ip}`.",
                    "Observe the state reported as `VULNERABLE` — the script only sends a malformed "
                    "transaction and inspects the returned status code, it never runs exploit "
                    "shellcode.",
                    f"Corroborate with a second scanner, e.g. `nxc smb {svc.ip} -M ms17-010` (or "
                    f"Metasploit's `auxiliary/scanner/smb/smb_ms17_010` in check-only mode), and "
                    f"confirm it also flags the target as likely vulnerable.",
                    "Fingerprint the OS build from the `smb-os-discovery` output and cross-reference "
                    "it against the MS17-010 patch level to confirm the update is genuinely missing "
                    "rather than mitigated.",
                    "To gauge blast radius, count how many other in-scope hosts expose 445/139 with "
                    "SMBv1 still enabled, as each is a wormable pivot from this one.",
                    "Do not launch the exploit against production hosts; document and report.",
                ],
                impact="Successful exploitation yields code execution as SYSTEM with no credentials, "
                       "giving complete control of the host: the attacker can dump the local SAM and "
                       "cached domain credentials, install persistence, and read or encrypt any data "
                       "it holds. Because the flaw is wormable over SMBv1, a single foothold can be "
                       "scripted to auto-propagate to every other unpatched host on the internal "
                       "network within minutes — the exact pattern that let WannaCry and NotPetya "
                       "cripple entire enterprises. Credentials harvested from the host frequently "
                       "include domain accounts, enabling escalation toward domain-controller "
                       "compromise and network-wide ransomware deployment. On a flat internal network "
                       "with broad SMB reachability this single finding is effectively a path to full "
                       "domain compromise and mass service outage.",
                remediation=("Apply the MS17-010 cumulative update (or a later rollup that supersedes "
                             "it) on this host as an emergency change, then reboot to load the patched "
                             "srv.sys. Disable SMBv1 entirely rather than relying on the patch alone: "
                             "on modern Windows run `Disable-WindowsOptionalFeature -Online "
                             "-FeatureName SMB1Protocol`, and on Samba set `server min protocol = SMB2`. "
                             "Restrict SMB (TCP 445/139) with host firewalls and VLAN segmentation so "
                             "it is never reachable from user or untrusted segments, and require SMB "
                             "signing to blunt relay follow-ups. Because EternalBlue may already have "
                             "been used, treat the host as potentially compromised: hunt for "
                             "DoublePulsar implants, unexpected services and new local accounts, and "
                             "rebuild from known-good media if any indicator is found. Deploy IDS "
                             "signatures for the MS17-010 transaction pattern and alert on any SMBv1 "
                             "usage going forward."),
                evidence=self.grab(out, "ms17-010"),
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2017-0143",
                    "https://docs.microsoft.com/security-updates/securitybulletins/2017/ms17-010",
                    "https://attack.mitre.org/techniques/T1210/",
                ],
            ))

        # 2) MS08-067 --------------------------------------------------------
        if re.search(r"smb-vuln-ms08-067.*VULNERABLE", out, re.I | re.S):
            findings.append(self.finding(
                svc,
                title="MS08-067 Server Service RCE (CVE-2008-4250)",
                description=("The Server service (srvsvc) on this host is vulnerable to MS08-067, a "
                             "stack-based buffer overflow in the NetprPathCanonicalize / "
                             "NetPathCanonicalize routine of netapi32.dll that Microsoft patched "
                             "out-of-band in October 2008. The function fails to correctly canonicalise "
                             "a crafted path containing `..\\` traversal sequences supplied through the "
                             "SRVSVC RPC interface, which is reachable over the SMB named pipe "
                             "`\\PIPE\\srvsvc`, overflowing a fixed-size stack buffer with attacker-"
                             "controlled data. On Windows 2000, XP and Server 2003 the affected RPC "
                             "method can be invoked without authentication, so a remote attacker gains "
                             "arbitrary code execution in the Server service, which runs as SYSTEM. "
                             "Reliable, weaponised exploits have been public for over a decade — this "
                             "is Metasploit's ms08_067_netapi module and the vector the Conficker worm "
                             "used to infect millions of hosts. Its presence is definitive proof that "
                             "the host is an unsupported, long-unpatched legacy Windows system that "
                             "should not be on a production network."),
                cwe="CWE-119: Improper Restriction of Operations within Memory Buffer Bounds",
                cvss_score=10.0,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                steps=[
                    f"Confirm SMB/RPC is reachable and legacy: "
                    f"`nmap -p {svc.port} --script smb-os-discovery {svc.ip}` and note a Windows "
                    f"2000/XP/2003 banner.",
                    f"Run the safe detection script: "
                    f"`nmap -p {svc.port} --script smb-vuln-ms08-067 {svc.ip}`.",
                    "Observe the state reported as `VULNERABLE` — the script fingerprints the "
                    "vulnerable code path with a benign RPC request and does not deliver a payload.",
                    "Cross-reference the `smb-os-discovery` build (e.g. Windows XP SP2/SP3 or Server "
                    "2003) against the MS08-067 fix, confirming the update cannot be present on an "
                    "unsupported OS.",
                    "To gauge blast radius, note whether the host holds shared data or trust "
                    "relationships that would make its compromise a stepping stone rather than an "
                    "isolated loss.",
                    "Do not launch the exploit; the confirmation above is sufficient to report the "
                    "finding.",
                ],
                impact="Exploitation gives unauthenticated remote code execution as SYSTEM — complete "
                       "takeover of the host with no credentials and highly reliable public tooling. "
                       "The attacker can immediately dump local password hashes, pivot using any "
                       "cached or reused domain credentials, and keep the box as a persistent foothold "
                       "inside the network. Because such systems are typically unmanaged and "
                       "unmonitored, the compromise can go undetected while the attacker stages lateral "
                       "movement toward higher-value targets. A single legacy host like this frequently "
                       "becomes the initial breach point for a full internal compromise.",
                remediation="Decommission or rebuild the unsupported operating system — retiring it is "
                            "the correct fix, as no current security baseline supports Windows "
                            "2000/XP/2003. If it genuinely must remain for a legacy application, apply "
                            "the MS08-067 patch (KB958644), isolate the host on a dedicated firewalled "
                            "VLAN with no inbound SMB from user networks, and front the required "
                            "application with a modern supported system. Restrict TCP 445/139 to an "
                            "explicit allow-list, disable unnecessary services, and place the host "
                            "under strict monitoring. Treat any such system as an interim measure with "
                            "a documented, dated decommission plan.",
                evidence=self.grab(out, "ms08-067"),
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2008-4250",
                    "https://attack.mitre.org/techniques/T1210/",
                ],
            ))

        # 3) SMB signing not required ---------------------------------------
        if re.search(r"message_signing:\s*(disabled|supported)", out, re.I) or \
                re.search(r"Message signing (enabled but not required|disabled)", out, re.I):
            required = re.search(r"message_signing:\s*required", out, re.I)
            if not required:
                findings.append(self.finding(
                    svc,
                    title="SMB Signing Not Required",
                    description=("The SMB service negotiates but does not require message signing, "
                                 "the per-packet integrity mechanism that cryptographically binds "
                                 "each SMB request to the authenticated session (HMAC-MD5 under NTLM, "
                                 "AES-CMAC/AES-GMAC under SMB3). When signing is merely 'enabled but "
                                 "not required', client and server will complete an unsigned session "
                                 "if either side omits it, so an active attacker sitting in the "
                                 "authentication path is never detected. This is the precondition for "
                                 "NTLM relay: an attacker who coerces a victim into authenticating to "
                                 "them — via LLMNR/NBT-NS/mDNS poisoning, a malicious UNC path, "
                                 "PetitPotam/WebDAV-style coercion, or ARP spoofing — can forward that "
                                 "NTLM handshake to this host and be authenticated as the victim, "
                                 "because the host cannot distinguish the relayed session from a "
                                 "legitimate one. No password cracking is involved; the attacker "
                                 "simply rides the victim's live authentication. If the relayed "
                                 "identity is a local administrator on this host, the attacker gains "
                                 "administrative access and, typically, SYSTEM-level code execution."),
                    cwe="CWE-287: Improper Authentication",
                    cvss_score=8.1,
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                    steps=[
                        f"Run: `nmap -p {svc.port} --script smb-security-mode,smb2-security-mode "
                        f"{svc.ip}`.",
                        "Observe `message_signing: disabled` or `enabled but not required` in the "
                        "output, confirming the host will accept unsigned sessions.",
                        "Cross-check with: `nxc smb {ip}` / `crackmapexec smb {ip}` which flags "
                        "`signing:False`.".replace("{ip}", svc.ip),
                        "Confirm the host's role — a member server or workstation reporting "
                        "`signing:False` is directly relayable, whereas a domain controller should "
                        "already require signing by default.",
                        "Safely gauge exposure by enumerating which other in-scope hosts also show "
                        "`signing:False`, since each is a valid relay destination for any coerced "
                        "authentication.",
                        "Do not perform an actual relay against production; the negotiated security "
                        "mode above is sufficient evidence.",
                    ],
                    impact="An attacker positioned to capture or coerce NTLM authentication can relay "
                           "it to this host and act as the coerced account with no cracking required. "
                           "If a domain administrator or a local administrator of this host is "
                           "relayed, the attacker obtains administrative access and can execute code "
                           "(e.g. via service creation or scheduled tasks), dump the SAM and LSASS "
                           "secrets, and establish persistence. Relayed sessions are commonly chained "
                           "with LLMNR/NBT-NS poisoning across a subnet to harvest and relay many "
                           "identities, turning one listening position into broad access. In Active "
                           "Directory environments this technique is a well-trodden path from an "
                           "unprivileged foothold to lateral movement and, ultimately, domain "
                           "compromise.",
                    remediation=("Enforce SMB signing everywhere. Domain controllers require it by "
                                 "default; apply the same to all member servers and workstations via "
                                 "the GPO 'Microsoft network server: Digitally sign communications "
                                 "(always)' = Enabled and its client counterpart 'Microsoft network "
                                 "client: Digitally sign communications (always)' = Enabled. On Samba "
                                 "set `server signing = mandatory`. Cut off the coercion vectors that "
                                 "feed relay: disable LLMNR (GPO 'Turn off multicast name resolution') "
                                 "and NBT-NS, enable Extended Protection for Authentication/channel "
                                 "binding on services behind it, and prefer Kerberos over NTLM by "
                                 "auditing and then restricting NTLM ('Network security: Restrict "
                                 "NTLM'). Monitor for relay indicators such as authentications arriving "
                                 "for an account from an unexpected source host."),
                    evidence=self.grab(out, "message_signing") or self.grab(out, "signing"),
                    references=[
                        "https://cwe.mitre.org/data/definitions/287.html",
                        "https://www.thehacker.recipes/a-d/movement/ntlm/relay",
                        "https://attack.mitre.org/techniques/T1557/001/",
                    ],
                ))

        # 4) SMBv1 enabled ---------------------------------------------------
        if re.search(r"SMBv1|NT LM 0\.12|smb-protocols.*1\.0", out, re.I) and \
                "SMBv1: disabled" not in out:
            findings.append(self.finding(
                svc,
                title="Legacy SMBv1 Protocol Enabled",
                description=("The server still advertises support for SMBv1 (the CIFS-era dialect "
                             "negotiated as NT LM 0.12), a protocol Microsoft has formally deprecated "
                             "and removes by default from current Windows. SMBv1 predates the security "
                             "features of SMB2/3: it has no pre-authentication integrity, no secure "
                             "dialect negotiation, weak or absent signing, and permits anonymous IPC$ "
                             "tree connects — which is why it hosts an outsized share of critical SMB "
                             "vulnerabilities including MS17-010 (EternalBlue) and MS08-067. Keeping "
                             "it enabled also allows downgrade attacks: an active attacker can force "
                             "clients that would otherwise use SMB2/3 down to SMBv1, stripping the "
                             "newer protocol's signing and encryption protections. Even when no "
                             "specific exploit is currently present, SMBv1 is an obsolete, "
                             "unpatched-by-design attack surface that widens the host's exposure with "
                             "no legitimate benefit on a modern network. Microsoft's guidance is "
                             "unambiguous — remove SMBv1 entirely."),
                cwe="CWE-477: Use of Obsolete Function",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Run: `nmap -p {svc.port} --script smb-protocols {svc.ip}`.",
                    "Observe `SMBv1 (dangerous)` / dialect `NT LM 0.12` listed among the supported "
                    "protocols, confirming the deprecated dialect is negotiable.",
                    f"Corroborate with `nxc smb {svc.ip}` or `smbclient -m NT1 -N -L //{svc.ip}/`, "
                    f"which only succeed if the server accepts SMBv1.",
                    "Identify which clients still depend on SMBv1 (legacy scanners, NAS appliances, "
                    "XP/2003 systems) so removal can be planned without breaking dependencies.",
                    "To gauge blast radius, note whether SMBv1-specific critical vulnerabilities "
                    "(e.g. MS17-010) are also flagged on this host, which would elevate this from "
                    "exposure to imminent RCE.",
                ],
                impact="Retaining SMBv1 keeps the host exposed to its catalogue of wormable, "
                       "unauthenticated exploits and to protocol-downgrade attacks that neutralise "
                       "SMB2/3 hardening. An attacker on the network can target SMBv1-only flaws or "
                       "force a downgrade to weaken signing and encryption, facilitating relay and "
                       "man-in-the-middle capture of SMB traffic. Because SMBv1 is frequently the "
                       "vector for self-propagating malware, one exposed host can become the entry "
                       "and spread point for network-wide ransomware. In aggregate it materially "
                       "raises both the likelihood and the blast radius of an SMB-based compromise on "
                       "this segment.",
                remediation="Disable SMBv1 on this host (Windows: `Disable-WindowsOptionalFeature "
                            "-Online -FeatureName SMB1Protocol` for both server and client components, "
                            "then reboot; Samba: set `server min protocol = SMB2` and "
                            "`client min protocol = SMB2`). Before removal, use the built-in SMB1 "
                            "auditing (`Set-SmbServerConfiguration -AuditSmb1Access $true`, then "
                            "review the SMBServer/Audit event log) to find any remaining SMBv1 clients "
                            "and migrate or retire them. Block TCP 445/139 from untrusted segments and "
                            "require SMB signing plus SMB3 encryption to prevent downgrade and "
                            "interception. Standardise SMBv1 removal across the estate via a baseline "
                            "GPO so it cannot silently return on rebuilt or newly joined hosts.",
                evidence=self.grab(out, "smb-protocols"),
                references=["https://learn.microsoft.com/windows-server/storage/file-server/"
                            "troubleshoot/detect-enable-and-disable-smbv1-v2-v3"],
            ))

        # 5) Null session / anonymous enumeration ----------------------------
        null_ind = (re.search(r"NULL session", combined, re.I) or
                    re.search(r"Server allows session using username '', password ''", combined, re.I) or
                    re.search(r"\[\+\].*(Enumerating|Users|Shares) via RID cycling", e4l, re.I) or
                    re.search(r"Domain Users found|users via RID", e4l, re.I))
        if null_ind:
            findings.append(self.finding(
                svc,
                title="SMB Anonymous / Null Session Information Disclosure",
                description=("The host accepts anonymous 'null session' SMB connections — a tree "
                             "connect to the IPC$ share using an empty username and password. Once "
                             "connected, an unauthenticated client can reach several MS-RPC "
                             "interfaces exposed over SMB named pipes, notably SAMR (`\\PIPE\\samr`) "
                             "and LSARPC (`\\PIPE\\lsarpc`), which are designed to answer directory "
                             "and account queries. Through them an attacker enumerates local and "
                             "domain users, groups and memberships, the account and password policy, "
                             "and the machine's OS and domain details; where direct enumeration is "
                             "blocked, RID cycling (resolving successive relative identifiers via LSA "
                             "lookups) reconstructs the user list anyway. This behaviour is a hangover "
                             "from legacy Windows/NetBIOS defaults and is frequently left enabled on "
                             "Samba and older member servers. None of it requires credentials, so the "
                             "host effectively hands an attacker a validated roster of accounts and "
                             "the exact policy governing them."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Run: `enum4linux-ng -A {svc.ip}` (or `enum4linux -a {svc.ip}`).",
                    f"Alternatively: `smbclient -N -L //{svc.ip}/` for a null-session share list.",
                    "Observe enumeration of users, groups, shares and password policy returned "
                    "without supplying any credentials, confirming null-session access.",
                    f"Verify RID cycling specifically with "
                    f"`nxc smb {svc.ip} -u '' -p '' --rid-brute`, which resolves account names from "
                    f"successive RIDs even when direct SAMR enumeration is restricted.",
                    f"Confirm the anonymous IPC$ bind manually with `rpcclient -U '' -N {svc.ip}` "
                    f"followed by `enumdomusers`, and note that the query succeeds.",
                    "Record the count of accounts and any privileged group names disclosed, as these "
                    "directly size the downstream password-spraying and targeting effort.",
                ],
                impact="The disclosed usernames give an attacker a precise, validated target list "
                       "for password spraying and credential stuffing against this and every other "
                       "service in the environment, while the leaked password policy (lockout "
                       "threshold and duration) lets them spray safely without triggering lockouts. "
                       "Group memberships reveal which accounts are privileged, and any service "
                       "accounts surfaced this way are prime Kerberoasting targets. The OS, domain "
                       "and share detail sharpens social engineering and further exploitation. On its "
                       "own this is information disclosure, but in practice it is the reconnaissance "
                       "step that makes subsequent credential attacks and lateral movement "
                       "dramatically more efficient and stealthy.",
                remediation=("Restrict anonymous access. On Windows set 'Network access: Do not allow "
                             "anonymous enumeration of SAM accounts' and '...of SAM accounts and "
                             "shares' to Enabled (registry `RestrictAnonymousSAM` = 1 and "
                             "`RestrictAnonymous` = 1), and set 'Network access: Restrict anonymous "
                             "access to Named Pipes and Shares' = Enabled. On Samba set "
                             "`restrict anonymous = 2`, remove `guest ok`/`map to guest = Bad User` "
                             "where not required, and constrain the exposed pipes. Filter SMB "
                             "(445/139) so it is reachable only from management networks, and monitor "
                             "for anonymous IPC$ binds and RID-cycling patterns (bursts of SAMR/LSA "
                             "lookups from a single source). Verify the fix by re-running the "
                             "null-session enumeration and confirming it is refused."),
                evidence=(self.grab(e4l, "user", 900) or self.grab(combined, "NULL session")),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://attack.mitre.org/techniques/T1087/",
                ],
            ))

        # 6) Anonymous/guest readable shares --------------------------------
        share_hits = re.findall(r"^\s*(\S+)\s+(READ|READ, WRITE|WRITE).*$", smbmap, re.M)
        readable = [s for s, perm in share_hits
                    if s.upper() not in ("IPC$",) and "NO ACCESS" not in perm]
        if readable:
            findings.append(self.finding(
                svc,
                title="SMB Shares Readable Without Authentication",
                description=("This host exposes one or more SMB shares that a client can mount and "
                             "read without presenting valid credentials, reached either through the "
                             "anonymous null session or a Guest-account mapping: "
                             + ", ".join(sorted(set(readable))) + ". SMB access control is layered — "
                             "a share-level permission and the underlying NTFS/filesystem ACL — and a "
                             "misconfiguration at either layer (a share granting "
                             "Everyone/ANONYMOUS LOGON, or `guest ok = yes` on Samba) collapses both, "
                             "so the files beneath the share are served to any unauthenticated "
                             "network client. File shares routinely accumulate backups, scripts, "
                             "configuration files and departmental documents whose sensitivity is "
                             "long forgotten, so anonymous read access commonly exposes far more than "
                             "was ever intended. An attacker needs only network reachability to "
                             "445/139 to browse and copy everything the share exposes."),
                cwe="CWE-732: Incorrect Permission Assignment for Critical Resource",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"List shares and their access levels: `smbmap -H {svc.ip}` or "
                    f"`smbclient -N -L //{svc.ip}/`.",
                    f"Browse a readable share anonymously: `smbclient -N //{svc.ip}/<share>`.",
                    "Run `ls` and `recurse ON; ls` and observe that files and directories are listed "
                    "without any authentication.",
                    f"Enumerate readable content non-destructively across shares with "
                    f"`smbmap -H {svc.ip} -u '' -p '' -R`, which walks directory trees read-only.",
                    "Spot-check a single low-sensitivity file (e.g. `get README.txt`) to confirm the "
                    "read access is real rather than just a directory listing.",
                    "Catalogue the file types present (backups, `.config`, `.ps1`/`.bat`, "
                    "spreadsheets) to gauge sensitivity and blast radius without exfiltrating bulk "
                    "data.",
                ],
                impact="Any unauthenticated attacker who can reach the host can read and copy the "
                       "exposed files in full. In practice such shares leak highly sensitive material "
                       "— plaintext credentials and connection strings in scripts and config files, "
                       "database or system backups, private keys, PII, financial records and internal "
                       "documentation — which directly enables further compromise. Credentials "
                       "recovered from an open share are frequently valid elsewhere, turning a "
                       "file-disclosure issue into account takeover and lateral movement across the "
                       "domain. If any exposed share is also writable, the attacker can plant "
                       "malicious files or poison scripts and shortcuts, escalating from disclosure to "
                       "code execution.",
                remediation="Remove anonymous and guest access from every share. On Windows, delete "
                            "`Everyone`/`ANONYMOUS LOGON` from share and NTFS ACLs, grant access only "
                            "to specific groups following least privilege, and disable the Guest "
                            "account ('Accounts: Guest account status' = Disabled) and its network use "
                            "('Deny access to this computer from the network' including Guest). On "
                            "Samba set `guest ok = no` and `map to guest = Never` per share, define "
                            "explicit `valid users`, and enable `restrict anonymous = 2`. Audit share "
                            "contents and relocate or encrypt any credentials, keys or backups found "
                            "on general-purpose shares, restrict SMB to trusted networks, and enable "
                            "object-access auditing to detect anonymous reads. Re-test with "
                            "`smbclient -N` afterwards to confirm anonymous access is denied.",
                evidence=self.grab(smbmap, "Disk", 900) or smbmap[:900],
                references=[
                    "https://cwe.mitre.org/data/definitions/732.html",
                    "https://attack.mitre.org/techniques/T1135/",
                ],
            ))

        if not findings:
            self.log(f"{svc.ip}:{svc.port} SMB: no issues detected")
        return findings
