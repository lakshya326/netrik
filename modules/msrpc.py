"""MSRPC / RPC endpoint mapper (135) checks."""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule


class MSRPCModule(BaseModule):
    name = "msrpc"
    ports = [135]
    proto = "tcp"
    service_hints = ["msrpc", "epmap", "rpcbind"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        out = ""
        if self.have("nmap"):
            out = self.nmap(svc, scripts="msrpc-enum,rpc-grind,rpcinfo").out

        # rpcdump via impacket for a fuller endpoint list, if present.
        rpcdump = ""
        if self.have("rpcdump.py"):
            rpcdump = self.sh(["rpcdump.py", f"{svc.ip}"], timeout=120).out
        elif self.have("impacket-rpcdump"):
            rpcdump = self.sh(["impacket-rpcdump", f"{svc.ip}"], timeout=120).out

        combined = out + "\n" + rpcdump
        if re.search(r"ncacn_ip_tcp|Protocol:|MSRPC|Bind|UUID", combined, re.I):
            findings.append(self.finding(
                svc,
                title="MSRPC Endpoint Mapper Exposed",
                description=("The Windows RPC endpoint mapper (EPM) — the DCE/RPC portmapper defined "
                             "in MS-RPCE — is listening on TCP 135 and answering anonymous lookup "
                             "queries. RPC services on Windows register their interface UUIDs with the "
                             "EPM at startup and bind to dynamically-allocated high ports (typically "
                             "49152-65535); a client first queries the mapper on 135 with "
                             "`ept_map`/`ept_lookup` to discover which port a given interface is on. "
                             "Crucially this lookup requires no authentication, so any host that can "
                             "reach TCP 135 can retrieve the full inventory of registered interfaces, "
                             "their protocol sequences (ncacn_ip_tcp, ncacn_np) and their live ports. "
                             "That inventory is a precise map of the machine's remote attack surface — "
                             "Task Scheduler (ITaskSchedulerService), DCOM activation, the Print System "
                             "(MS-RPRN), the Encrypting File System Remote protocol (MS-EFSR) and DFS "
                             "Namespace management (MS-DFSNM). Several of these interfaces expose "
                             "methods that let an unauthenticated or low-privileged attacker coerce the "
                             "host into authenticating to an arbitrary destination (PetitPotam via "
                             "MS-EFSR, PrinterBug via MS-RPRN), turning simple reconnaissance into the "
                             "first link of an NTLM-relay chain."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the endpoint mapper is listening: run `nmap -p {svc.port} -sV {svc.ip}` "
                    f"and observe it reports `msrpc` / `Microsoft Windows RPC` on the open port, "
                    f"identifying the DCE/RPC portmapper.",
                    f"Enumerate registered interfaces without credentials: `rpcdump.py {svc.ip}` "
                    f"(or `nmap -p {svc.port} --script msrpc-enum {svc.ip}`).",
                    "Observe the returned list of interface UUIDs, protocol sequences "
                    "(`ncacn_ip_tcp`, `ncacn_np`) and their dynamically-assigned high ports, which "
                    "confirms the mapper answers anonymous `ept_lookup` queries.",
                    "Search the dump for coercion-relevant interfaces — MS-EFSR "
                    "(`c681d488-d850-11d0-8c52-00c04fd90f7e`), MS-RPRN "
                    "(`12345678-1234-abcd-ef00-0123456789ab`) and MS-DFSNM — whose presence "
                    "indicates a reachable authentication-coercion trigger.",
                    f"Corroborate the spooler exposure with `impacket-rpcdump {svc.ip}` and confirm "
                    f"the Print System interface (MS-RPRN) is bound to a live `ncacn_ip_tcp` endpoint.",
                    f"Gauge blast radius safely by confirming the advertised dynamic ports are "
                    f"actually reachable from your position: `nmap -p 49152-65535 {svc.ip}` should "
                    f"show the RPC service ports open, indicating the interfaces behind the mapper "
                    f"can be contacted (do not invoke any coercion method).",
                ],
                impact="On its own, an exposed endpoint mapper hands an attacker a complete, "
                       "credential-free blueprint of the RPC services running on the host, sharply "
                       "reducing the effort needed to locate an exploitable interface. The greater "
                       "danger is the coercion primitives it advertises: if MS-EFSR or MS-RPRN is "
                       "reachable, an attacker on the same network can force this machine — including "
                       "a Domain Controller, whose machine account is highly privileged — to "
                       "authenticate to an attacker-controlled host, capture that NTLM authentication, "
                       "and relay it with a tool such as ntlmrelayx. Relaying a DC's machine-account "
                       "authentication to AD CS web enrollment (ESC8) yields a certificate that "
                       "impersonates the DC, and relaying to LDAP can grant DCSync rights — either "
                       "path escalates from a single unauthenticated foothold to full domain "
                       "compromise. The same interface inventory also feeds lateral movement via DCOM "
                       "and Task Scheduler, and because the mapper is anonymous this reconnaissance "
                       "and coercion surface is available to any device that can route to TCP 135 on "
                       "the internal network.",
                remediation="TCP 135 cannot simply be blocked on Active Directory members, so control "
                            "it with layered measures. Restrict RPC/135 and the dynamic high-port "
                            "range (49152-65535) at host and network firewalls so only trusted "
                            "management subnets and domain infrastructure can reach the endpoint "
                            "mapper. Deploy RPC interface filters (`netsh rpc filter`) or the RPC "
                            "Firewall project to block the coercion interfaces MS-EFSR and MS-RPRN "
                            "from untrusted sources, and disable the Print Spooler where it is not "
                            "required (`Set-Service -Name Spooler -StartupType Disabled`, or the "
                            "`Allow Print Spooler to accept client connections` GPO) to remove the "
                            "PrinterBug trigger. Patch the PetitPotam/EFSRPC coercion vectors "
                            "(Microsoft ADV210003) and harden the relay targets: enforce SMB signing, "
                            "enable LDAP channel binding and signing, and require Extended Protection "
                            "for Authentication (EPA) on AD CS web enrollment while disabling NTLM "
                            "there. Finally, deploy `Network security: Restrict NTLM` policies and "
                            "monitor for anomalous machine-account authentications and unexpected "
                            "EFSRPC/spooler RPC calls to detect coercion attempts.",
                evidence=(self.grab(rpcdump, "Protocol", 900) or self.grab(out, "msrpc", 900)
                          or combined[:600]),
                references=["https://cwe.mitre.org/data/definitions/200.html",
                            "https://msrc.microsoft.com/update-guide/vulnerability/ADV210003"],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} MSRPC: endpoint mapper not enumerable")
        return findings
