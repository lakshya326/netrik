"""Miscellaneous service checks that don't warrant their own module.

Covers a handful of niche-but-dangerous services occasionally found on internal
networks:

* epmd    (TCP 4369) - Erlang Port Mapper Daemon, exposes cluster node/cookie surface.
* distccd (TCP 3632) - distcc distributed compiler daemon, classic unauth RCE.
* Cisco Smart Install (TCP 4786) - unauthenticated config theft / remote code exec.

Every check here is detection / validation only. We fingerprint the service and
confirm the insecure condition from real tool output. We never push a Smart
Install configuration, never fetch device configs, never run the distcc exploit,
and never authenticate to abuse a node cookie. The distcc NSE that we rely on is
itself a safe check that runs a single benign command (`id`) to prove the flaw.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule


class EpmdModule(BaseModule):
    name = "epmd"
    ports = [4369]
    proto = "tcp"
    service_hints = ["epmd", "erlang"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; epmd checks skipped")
            return findings

        out = self.nmap(svc, scripts="epmd-info").out

        # The epmd-info NSE only prints node/port data when the daemon actually
        # answers a NAMES request. Emit only when we see that response, not just
        # because -sV guessed the service name from the port number.
        responded = bool(re.search(
            r"epmd running on port|nodes:|name\s+\S+\s+at port|epmd-info", out, re.I))
        # A concrete node listing (name -> port) strengthens the evidence.
        has_nodes = bool(re.search(r"name\s+\S+\s+at port\s+\d+|:\s*\d{3,5}\b", out, re.I))

        if responded:
            findings.append(self.finding(
                svc,
                title="Erlang Port Mapper Daemon (epmd) Exposed",
                description=(
                    "The Erlang Port Mapper Daemon (epmd) is the name-resolution service bundled "
                    "with the Erlang runtime; it listens on TCP 4369 and maps the symbolic name of "
                    "each distributed Erlang/Elixir node to the ephemeral TCP port that node's "
                    "distribution listener is bound to. It speaks a small length-prefixed binary "
                    "protocol with no authentication of any kind, so an unauthenticated NAMES_REQ "
                    "(0x6e) query returns every registered node and its live distribution port - "
                    "exactly the metadata that products such as RabbitMQ, CouchDB, Riak, ejabberd "
                    "and any Phoenix/Elixir application publish when they start. epmd itself is only "
                    "a directory, but the ports it advertises speak the Erlang distribution "
                    "protocol, where any peer that presents the correct shared magic cookie is "
                    "trusted as a full cluster member able to evaluate arbitrary Erlang via "
                    "primitives like `rpc:call/4` and `erlang:apply/3` - that is, remote code "
                    "execution. The cookie is a shared secret held in `~/.erlang.cookie`, and in "
                    "real deployments it is routinely left at an auto-generated but readable value, "
                    "reused across every node, or set to a short guessable string, so leaking the "
                    "topology through epmd is the reconnaissance step that immediately precedes "
                    "cluster takeover. Exposing epmd to the network therefore hands an attacker a "
                    "precise map of the internal messaging/database clustering fabric and the exact "
                    "ports to target for a cookie-based compromise. This check only enumerates the "
                    "exposed nodes; it does not attempt to connect with a cookie or run code."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the port is open and fingerprinted as epmd rather than an unknown "
                    f"or `tcpwrapped` service: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Enumerate the registered distribution nodes: "
                    f"`nmap -p {svc.port} --script epmd-info {svc.ip}`.",
                    "Observe each node name paired with the dynamic distribution port advertised "
                    "for it in the script output; this is the live clustering surface an attacker "
                    "would target next.",
                    f"Manually corroborate the NSE result with `epmd -names -address {svc.ip}` "
                    f"(or by sending a raw NAMES request: "
                    f"`echo -ne '\\x00\\x01n' | nc {svc.ip} {svc.port}`) and confirm the daemon "
                    "returns the same `name <node> at port <n>` listing.",
                    "Gauge blast radius without touching the cluster by counting the distinct "
                    "nodes returned and cross-referencing each advertised port against the "
                    "services running on the host (RabbitMQ, CouchDB, etc.), which reveals how "
                    "much of the estate sits behind one epmd/cookie trust boundary.",
                    "Do NOT attempt to connect to a distribution port with a guessed cookie; "
                    "recording the exposed node/port surface is sufficient. If a node cookie "
                    "is later found to be default or weak, note the escalation to remote code "
                    "execution.",
                ],
                impact=(
                    "Enumerating epmd yields the internal Erlang/Elixir clustering topology - node "
                    "names, how many hosts are clustered, and the exact live distribution ports - "
                    "which is the precise target list for the next stage of an attack. Where any "
                    "node's magic cookie is the default, weak, or has leaked (for example via a "
                    "world-readable `~/.erlang.cookie`, a configuration-management repository, or a "
                    "container image layer), an attacker connects to an advertised distribution "
                    "port, presents the cookie, and is trusted as a full cluster peer able to run "
                    "arbitrary Erlang - remote code execution as the account running the node, "
                    "frequently the `rabbitmq`, `couchdb`, or application service user. From that "
                    "foothold every other node sharing the same cookie is reachable and equally "
                    "compromised, so a single leaked secret cascades into takeover of the entire "
                    "message bus or database cluster and all data flowing through it. On a flat "
                    "internal network this is a direct path from unauthenticated reconnaissance to "
                    "control of core middleware and lateral movement across the estate."),
                remediation=(
                    "Do not expose epmd or the Erlang distribution ports to untrusted networks: "
                    "bind epmd to loopback or a dedicated management interface (set "
                    "`ERL_EPMD_ADDRESS` / start with `-address 127.0.0.1`) and firewall both TCP "
                    "4369 and the distribution port range, which you should pin to a known window "
                    "with `inet_dist_listen_min`/`inet_dist_listen_max` so it can be ACL'd. Set a "
                    "long, random, per-cluster magic cookie (never the auto-generated default), "
                    "store `~/.erlang.cookie` mode 0400 owned by the service account, and rotate it "
                    "if it may have been exposed. Enable TLS for Erlang distribution "
                    "(`-proto_dist inet_tls` with an `ssl_dist_optfile`) so node-to-node traffic is "
                    "mutually authenticated and encrypted rather than relying on a shared cookie "
                    "alone. As defence in depth, alert on connections to the distribution ports and "
                    "on epmd queries that originate outside the management segment."),
                evidence=(self.grab(out, "epmd-info", span=900)
                          or self.grab(out, "epmd running", span=900)
                          or out[:600].strip()),
                references=[
                    "https://nmap.org/nsedoc/scripts/epmd-info.html",
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://www.erlang.org/doc/apps/ssl/ssl_distribution.html",
                ],
            ))
            if has_nodes:
                self.log(f"{loc} epmd: registered node listing captured")

        if not findings:
            self.log(f"{loc} epmd: no issues detected")
        return findings


class DistccModule(BaseModule):
    name = "distcc"
    ports = [3632]
    proto = "tcp"
    service_hints = ["distccd", "distcc"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; distcc checks skipped")
            return findings

        out = self.nmap(svc, scripts="distcc-cve2004-2687").out

        # The distcc-cve2004-2687 NSE proves the flaw by running a single benign
        # command (`id`) through the daemon and reporting VULNERABLE on success.
        # Only emit when the script actually reports the vulnerable state.
        if re.search(r"distcc.*VULNERABLE|VULNERABLE.*distcc|State:\s*VULNERABLE",
                     out, re.I | re.S):
            findings.append(self.finding(
                svc,
                title="distcc Daemon Remote Command Execution (CVE-2004-2687)",
                description=(
                    "distcc is a build accelerator that farms C/C++ compilation jobs out to a "
                    "pool of worker hosts, and the worker daemon distccd on TCP 3632 accepts those "
                    "jobs over a simple, unauthenticated wire protocol (the `DIST`/`ARGC`/`ARGV` "
                    "token stream). By design distccd executes the compiler command line it is "
                    "handed so that a remote client can drive `gcc`/`cc` on the worker, and it "
                    "performs no authentication of the client; in the vulnerable configuration it "
                    "also applies no restriction on which program the job may invoke. "
                    "CVE-2004-2687 abuses exactly this: because the supplied argument vector is "
                    "passed through to be executed without a fixed compiler allow-list, an "
                    "attacker submits a crafted job whose 'compiler' arguments instead run "
                    "arbitrary shell commands, and the daemon executes them as the account running "
                    "distccd. No credentials, tokens, or prior access are required - reachability "
                    "of TCP 3632 from the attacker's host is sufficient, which is why this is a "
                    "favourite internal-network foothold. The nmap detection script confirmed the "
                    "flaw by running a single harmless command (`id`) through the daemon and "
                    "echoing the returned user context; no exploit payload was delivered by this "
                    "assessment."),
                cwe="CWE-78: Improper Neutralization of Special Elements used in an OS Command "
                    "('OS Command Injection')",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Confirm the service: `nmap -p {svc.port} -sV {svc.ip}` "
                    "(identifies `distccd` and, where available, its version).",
                    f"Run the safe detection script: "
                    f"`nmap -p {svc.port} --script distcc-cve2004-2687 {svc.ip}`.",
                    "Observe the script report the state as VULNERABLE - it runs a single "
                    "benign command (`id`) through the daemon and echoes the returned "
                    "`uid=.../gid=...` line as proof the command executed server-side.",
                    "Confirm the daemon has no host restriction by noting that it accepted and "
                    "processed a job from your untrusted tester IP at all; a correctly locked-down "
                    "distccd (started with `--allow`) would have refused the connection outright.",
                    "Gauge blast radius from the returned `uid=.../gid=...` context (a `root` or "
                    "shared build-user identity means injected commands would run with that "
                    "privilege) and by enumerating other build/CI hosts on the same segment that "
                    "may run the same unrestricted daemon.",
                    "Do NOT run the full Metasploit `exploit/unix/misc/distcc_exec` module or "
                    "any command payload against production; the NSE proof is sufficient - "
                    "record the finding and report it.",
                ],
                impact=(
                    "This is unauthenticated remote command execution as the distccd service "
                    "account (commonly a dedicated `distcc` or `nobody` user, but on carelessly "
                    "configured hosts `root`). An attacker anywhere on the internal network gains "
                    "an interactive foothold on the build host with a single crafted job, and "
                    "build servers are a high-value target: they hold source code, signing keys, "
                    "and package-registry and cloud credentials in CI environment variables, and "
                    "the ability to alter the binaries and container images produced by the "
                    "pipeline - a supply-chain compromise that reaches every downstream system "
                    "consuming those artifacts. The same foothold serves as a pivot into the "
                    "CI/CD network and any credentials cached on the host. Because distcc worker "
                    "pools are typically deployed identically across many hosts, one confirmed "
                    "daemon usually implies a fleet that can be compromised the same way."),
                remediation=(
                    "Do not expose distccd to untrusted networks. Restrict the daemon to the build "
                    "farm with `--allow <trusted-cidr>` (distcc refuses any client outside the "
                    "allow-list), bind it to a management interface with `--listen`, and firewall "
                    "TCP 3632 so only known workers and masters can reach it. Prefer distcc's SSH "
                    "transport (`DISTCC_HOSTS` entries using the `@`/ssh syntax) or a masquerade "
                    "setup so jobs are authenticated and tunnelled rather than accepted from "
                    "anonymous clients, and upgrade to a current distcc release. Decommission "
                    "distcc entirely where it is no longer used. Treat any host that answered the "
                    "detection as potentially already compromised, and rotate any credentials or "
                    "signing material that lived on it."),
                evidence=(self.grab(out, "distcc-cve2004-2687", span=900)
                          or self.grab(out, "VULNERABLE", span=900)
                          or out[:600].strip()),
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2004-2687",
                    "https://nmap.org/nsedoc/scripts/distcc-cve2004-2687.html",
                    "https://www.rapid7.com/db/modules/exploit/unix/misc/distcc_exec/",
                ],
            ))

        if not findings:
            self.log(f"{loc} distcc: no issues detected")
        return findings


class SmartInstallModule(BaseModule):
    name = "cisco_smi"
    ports = [4786]
    proto = "tcp"
    service_hints = ["smart-install", "cisco"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; Cisco Smart Install check skipped")
            return findings

        out = self.nmap(svc).out  # -sV banner / service identification

        # Cisco Smart Install (SMI) has no authentication whatsoever, so a reachable
        # director on TCP 4786 is itself the exposure. Confirm from real output that
        # the port is open AND that the service looks like Smart Install / Cisco
        # (avoids false positives from some unrelated service squatting on 4786).
        port_open = bool(re.search(rf"\b{svc.port}/tcp\s+open\b", out, re.I))
        looks_smi = bool(re.search(r"smart-install|cisco|ios", out, re.I)) \
            or any(h in (svc.name or "").lower() for h in self.service_hints)

        if port_open and looks_smi:
            findings.append(self.finding(
                svc,
                title="Cisco Smart Install Exposed (Unauthenticated)",
                description=(
                    "Cisco Smart Install (SMI) is a plug-and-play provisioning feature in IOS and "
                    "IOS-XE that lets a designated 'director' push configuration and IOS images to "
                    "'client' switches with zero touch, and the client/director service listens on "
                    "TCP 4786 with no authentication whatsoever. The protocol trusts any host that "
                    "can reach the port: a client acts on Smart Install control messages that "
                    "instruct it to copy its running or startup configuration to an "
                    "attacker-controlled TFTP server, or to download and boot an attacker-supplied "
                    "IOS image or configuration file. Because the exchange is unauthenticated and "
                    "the message parser additionally contains a memory-corruption bug "
                    "(CVE-2018-0171), a reachable SMI service simultaneously exposes "
                    "credential/configuration theft and a pre-authentication remote-code-execution "
                    "primitive. Tooling such as SIET (Smart Install Exploitation Tool) and "
                    "Metasploit's `cisco_smart_install` modules automate both the configuration "
                    "exfiltration and the malicious-config push. Stolen configurations reveal SNMP "
                    "communities, VTY line passwords, and type-7 and (offline-crackable) enable "
                    "secrets, so a single exposed switch typically yields administrative control of "
                    "the device plus credentials that are reused elsewhere in the network. This "
                    "assessment only confirmed that the service is reachable and unauthenticated; "
                    "it did NOT fetch any configuration or push a config to the device."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=8.1,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Confirm the port is open and identified as Smart Install: "
                    f"`nmap -p {svc.port} -sV {svc.ip}` (reports `4786/tcp open smart-install`).",
                    "Note that Smart Install performs no authentication - reachability of the "
                    "director/client on TCP 4786 is itself the exposure, so there is no credential "
                    "to guess.",
                    "For read-only confirmation, use SIET in its identify/get-status mode "
                    "against the target (`python3 siet.py -i " + svc.ip + "`) to verify the "
                    "device answers Smart Install messages.",
                    "Gauge blast radius by identifying the device's role from its banner or "
                    "hostname (an access-layer switch versus a core/distribution device or an SMI "
                    "director) and by noting that any configuration retrievable via SMI would "
                    "expose reusable SNMP/VTY/enable credentials for the wider fabric - without "
                    "actually retrieving it.",
                    "Do NOT run SIET's config-grab (`-g`) or config-change (`-c`) actions "
                    "against production - those steal or overwrite the device configuration. "
                    "Confirming the service is reachable and unauthenticated is sufficient; "
                    "record the finding and report it.",
                ],
                impact=(
                    "An unauthenticated attacker on the network can retrieve the device's full "
                    "configuration - exposing SNMP read/write communities, VTY and enable "
                    "credentials, ACLs, and the network topology - and can push a crafted "
                    "configuration or boot a malicious IOS image, resulting in remote code "
                    "execution and complete takeover of the switch or router. Control of a network "
                    "device this deep in the fabric enables large-scale traffic interception and "
                    "manipulation, disabling of logging and ACLs, and use of the device as a "
                    "persistent pivot into otherwise segmented VLANs. The harvested SNMP strings "
                    "and enable/type-7 secrets are frequently reused across the estate, so one "
                    "exposed device commonly unlocks management access to many others. Against a "
                    "Smart Install director or a core switch the blast radius extends to the "
                    "routing and switching plane of the entire site."),
                remediation=(
                    "Disable Smart Install on every device where it is not actively used: run "
                    "`no vstack` in global configuration and confirm with `show vstack config` that "
                    "the role is now disabled. Where Smart Install is genuinely required, upgrade "
                    "to a fixed IOS/IOS-XE release (per Cisco advisory cisco-sa-20170214-smi and "
                    "CVE-2018-0171), and restrict TCP 4786 with an interface ACL and control-plane "
                    "policing so that only trusted management hosts - never user or untrusted "
                    "segments - can reach it. Rotate every credential that a stolen configuration "
                    "would have exposed (enable secrets, VTY passwords, SNMP communities), since "
                    "exposure must be assumed. As defence in depth, monitor for unsolicited "
                    "SMI/TFTP traffic and alert on configuration changes originating outside the "
                    "management network."),
                evidence=(self.grab(out, f"{svc.port}/tcp", span=400)
                          or self.grab(out, "smart-install", span=400)
                          or out[:400].strip()),
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2018-0171",
                    "https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20170214-smi",
                    "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20180409-smi",
                ],
            ))

        if not findings:
            self.log(f"{loc} cisco_smi: no issues detected")
        return findings
