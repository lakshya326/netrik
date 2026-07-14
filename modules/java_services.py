"""Java middleware services: AJP (8009), Java RMI (1099/1098), Oracle WebLogic (7001/7002).

Detection / validation only. These modules identify exposed Java middleware and
map it to well-known unauthenticated-deserialization / file-read CVEs. They never
send exploit payloads, gadget chains, or file-read/upload probes against the
target -- exploitation is left for a follow-up, authorised, manual step.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule


def _tomcat_ghostcat_vulnerable(out: str):
    """Best-effort: if a Tomcat version is visible, return True/False for CVE-2020-1938.

    Ghostcat affects Tomcat < 7.0.100, all 8.0.x, 8.5 < 8.5.51, and 9.0 < 9.0.31.
    Returns None when no version string is present (AJP -sV usually hides it).
    """
    m = re.search(r"Tomcat[ /]v?(\d+)\.(\d+)\.(\d+)", out, re.I)
    if not m:
        return None
    v = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    major, minor = v[0], v[1]
    if major <= 6:
        return True
    if major == 7:
        return v < (7, 0, 100)
    if major == 8:
        return v < (8, 5, 51) if minor == 5 else True   # every 8.0.x is affected
    if major == 9:
        return v < (9, 0, 31)
    return False                                         # 10.x and later are fixed


class AJPModule(BaseModule):
    name = "ajp"
    ports = [8009]
    proto = "tcp"
    service_hints = ["ajp13", "ajp"]

    NSE = "ajp-methods,ajp-headers"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; AJP/Ghostcat checks skipped")
            return findings

        out = self.nmap(svc, scripts=self.NSE).out
        haystack = out + " " + (svc.name or "") + " " + (svc.banner or "")

        # An AJP Connector responding to -sV / ajp-methods / ajp-headers is itself
        # the exposed Ghostcat attack surface. Emit only when AJP is actually seen.
        exposed = bool(re.search(r"ajp-methods|ajp-headers|ajp13|Apache\s*Jserv|AJP\b",
                                 haystack, re.I))
        if exposed:
            vuln = _tomcat_ghostcat_vulnerable(haystack)
            confirmed = vuln is True
            findings.append(self.finding(
                svc,
                title="Apache Tomcat AJP Ghostcat (CVE-2020-1938)",
                description=(
                    "The Apache JServ Protocol (AJP) is a binary protocol that a front-end web "
                    "server (Apache httpd or nginx via mod_jk / mod_proxy_ajp) uses to forward "
                    "requests to a back-end Tomcat servlet container, and by design it implicitly "
                    "trusts whatever proxy connects to it -- the connector carries no "
                    "authentication of its own. Here the AJP Connector (normally port 8009) is "
                    "bound to a network-reachable interface instead of being kept behind a trusted "
                    "proxy on loopback, exposing that trust boundary to any host that can reach the "
                    "port. Ghostcat (CVE-2020-1938) abuses this: AJP request packets can carry "
                    "arbitrary request attributes, and Tomcat maps the attributes "
                    "`javax.servlet.include.request_uri`, `javax.servlet.include.path_info` and "
                    "`javax.servlet.include.servlet_path` straight into the DefaultServlet, letting "
                    "an unauthenticated attacker steer file reads to any path under the web "
                    "application root such as `WEB-INF/web.xml`, source files and "
                    "credential-bearing configuration. Where the application accepts an upload of "
                    "any content (even an avatar or a document), the same attribute manipulation "
                    "makes Tomcat parse that uploaded file as a JSP, escalating arbitrary file read "
                    "to remote code execution via file inclusion. "
                    + ("The Tomcat version observed falls inside the affected range (<7.0.100, "
                       "every 8.0.x, <8.5.51, <9.0.31), so the host is very likely directly "
                       "exploitable." if confirmed else
                       "The Tomcat version could not be read over AJP -- the connector normally "
                       "suppresses version banners -- so the exposure is rated high risk pending "
                       "confirmation of the running Tomcat build.")),
                cwe="CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
                cvss_score=9.8 if confirmed else 8.1,
                cvss_vector=("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if confirmed
                             else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                steps=[
                    f"Confirm the exposed connector: run `nmap -p {svc.port} -sV {svc.ip}` and "
                    "verify the service is fingerprinted as `ajp13` / Apache JServ Protocol rather "
                    "than HTTP.",
                    f"Enumerate the connector safely: run `nmap -p {svc.port} --script "
                    f"ajp-methods,ajp-headers {svc.ip}`.",
                    "Observe the AJP Connector answering the `ajp-methods` / `ajp-headers` scripts "
                    "with its allowed methods and forwarded headers, confirming a live, "
                    "network-reachable AJP interface that is not fronted by a trusted proxy.",
                    "Correlate the running Tomcat build against CVE-2020-1938 (affected: <7.0.100, "
                    "every 8.0.x, <8.5.51, <9.0.31); 10.x and current 9.0.x / 8.5.x builds are "
                    "patched.",
                    f"Gauge blast radius without exploiting: from an allowed host confirm the port "
                    f"is reachable across the segment with `nc -vz {svc.ip} {svc.port}`, and "
                    "establish whether a legitimate reverse proxy -- not arbitrary internal hosts "
                    "-- is the only intended client.",
                    "Detection only: a read-only Ghostcat proof-of-concept can demonstrate "
                    "`WEB-INF/web.xml` retrieval to prove file read; do NOT run the upload-to-JSP "
                    "RCE variant against a production system.",
                ],
                impact=(
                    "An unauthenticated attacker with a route to this port can retrieve "
                    "`WEB-INF/web.xml`, Spring or Struts configuration, `context.xml` and compiled "
                    "or source classes, harvesting database connection strings, API keys and "
                    "hard-coded credentials that frequently unlock the back-end database and "
                    "adjacent services. If the application exposes any upload feature -- even an "
                    "image or document field -- the read primitive chains into JSP execution and "
                    "yields remote code execution as the Tomcat service account, giving the "
                    "attacker a shell on the application server. From that foothold they can read "
                    "the full application data set, harvest cached session tokens and pivot deeper "
                    "into the internal network, since middleware hosts commonly hold trusted "
                    "connectivity to databases and internal APIs. Because a single exposed AJP "
                    "Connector needs no credentials and is trivially scriptable, it is an "
                    "attractive target for both targeted intrusion and commodity ransomware "
                    "operators sweeping the internal range."),
                remediation=(
                    "If no front-end proxy uses AJP, remove the AJP/1.3 `<Connector>` element from "
                    "`server.xml` entirely so the connector never starts. If AJP is genuinely "
                    "required, bind it to loopback by setting the connector's `address` attribute "
                    "to `127.0.0.1`, and configure a shared `secret`/`requiredSecret` together with "
                    "`secretRequired=true` so the connector rejects any packet that does not "
                    "present the secret. Upgrade Tomcat to a fixed release -- 9.0.31, 8.5.51, "
                    "7.0.100 or later -- which ships these hardened AJP defaults, and enforce a "
                    "host firewall or network ACL so only the sanctioned reverse proxy can reach "
                    "the port. As defence in depth, move middleware onto a dedicated management "
                    "VLAN and alert on AJP connections that originate from any host other than the "
                    "legitimate proxy."),
                evidence=self.grab(out, "ajp-methods") or self.grab(out, "ajp-headers")
                         or self.grab(out, "ajp13") or out[:400],
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2020-1938",
                    "https://nmap.org/nsedoc/scripts/ajp-methods.html",
                    "https://tomcat.apache.org/security-9.html",
                ],
            ))

        if not findings:
            self.log(f"{loc} ajp: no issues detected")
        return findings


class RMIModule(BaseModule):
    name = "rmi"
    ports = [1099, 1098]
    proto = "tcp"
    service_hints = ["rmiregistry", "java-rmi", "rmi"]

    NSE = "rmi-dumpregistry,rmi-vuln-classloader"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; Java RMI checks skipped")
            return findings

        out = self.nmap(svc, scripts=self.NSE).out
        haystack = out + " " + (svc.name or "") + " " + (svc.banner or "")

        classloader_vuln = bool(re.search(r"rmi-vuln-classloader.*VULNERABLE", out, re.I | re.S))
        registry_exposed = bool(re.search(
            r"rmi-dumpregistry|Registry listing|java-rmi|rmiregistry|RMI Registry|"
            r"@\S+:\d+|remoteobject", haystack, re.I))

        if classloader_vuln or registry_exposed:
            findings.append(self.finding(
                svc,
                title="Java RMI Registry Exposed / Deserialization Surface",
                description=(
                    "Java Remote Method Invocation (RMI) lets a client look up remote objects by "
                    "name in a registry (typically TCP 1099/1098) and invoke their methods across "
                    "the network, and every method argument travels as a native Java serialized "
                    "object stream that the server reconstructs with `ObjectInputStream."
                    "readObject()`. Because `readObject()` instantiates whatever class the incoming "
                    "stream names and runs its deserialization callbacks before the application "
                    "ever validates the data, an attacker who can reach the registry or a bound "
                    "remote object controls the deserialization of untrusted input (CWE-502). When "
                    "a usable gadget chain is present on the server classpath -- Commons-Collections, "
                    "Spring, Groovy, ROME and similar libraries that ysoserial weaponises -- this "
                    "deserialization is a well-worn path to unauthenticated remote code execution, "
                    "and the registry itself will deserialize a crafted object during a bind or "
                    "lookup call. Exposing the registry to the network removes the only practical "
                    "barrier, since RMI applies no transport encryption or authentication by "
                    "default. "
                    + ("The rmi-vuln-classloader script reported the service VULNERABLE: the JVM "
                       "permits remote class loading (`useCodebaseOnly=false`), so an attacker can "
                       "point the server at an attacker-hosted codebase and have it fetch and "
                       "execute arbitrary classes directly -- exploitation does not even depend on "
                       "a gadget already present on the classpath." if classloader_vuln else
                       "The exposed registry and any remote objects it binds form a live "
                       "deserialization attack surface whose exploitability depends on the gadgets "
                       "present on the classpath, and should be treated as high risk until the "
                       "registry is removed from network exposure.")),
                cwe="CWE-502: Deserialization of Untrusted Data",
                cvss_score=9.8 if classloader_vuln else 8.1,
                cvss_vector=("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" if classloader_vuln
                             else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                steps=[
                    f"Identify the service: run `nmap -p {svc.port} -sV {svc.ip}` and confirm it "
                    "is fingerprinted as Java RMI / `rmiregistry` rather than a generic Java "
                    "service.",
                    f"Enumerate the registry and codebase policy: run `nmap -p {svc.port} --script "
                    f"rmi-dumpregistry,rmi-vuln-classloader {svc.ip}`.",
                    "Observe `rmi-dumpregistry` listing the bound object names and their "
                    "remote-object references -- the endpoints whose method arguments are "
                    "deserialized on the server (the attack surface)"
                    + (", and `rmi-vuln-classloader` reporting the state as VULNERABLE, which "
                       "confirms remote class loading is enabled." if classloader_vuln else "."),
                    f"Corroborate manually with a dedicated RMI tool, e.g. `rmg enum {svc.ip} "
                    f"{svc.port}` (remote-method-guesser), which lists the bound names, the server "
                    "codebase and whether the registry itself is deserialization-vulnerable.",
                    f"Gauge blast radius without exploiting: confirm the port answers from other "
                    f"segments with `nc -vz {svc.ip} {svc.port}` and establish whether the registry "
                    "should have been reachable outside its own host at all.",
                    "Map the enumerated remote objects and classpath to known ysoserial gadget "
                    "chains for the report only; do NOT send gadget or class-loading payloads "
                    "against a production system.",
                ],
                impact=(
                    "An unauthenticated attacker who can reach this port can deliver a serialized "
                    "gadget chain to the registry or a bound remote object and execute arbitrary "
                    "operating-system commands as the account running the JVM, typically an "
                    "application or service account with broad local rights. That yields a shell "
                    "on the host, from which the attacker reads application data and configuration, "
                    "harvests any credentials, tokens or keystores cached on the box, and pivots to "
                    "the databases and internal services the middleware is trusted to reach. Where "
                    "remote class loading is reported VULNERABLE, exploitation is direct and highly "
                    "reliable because the attacker supplies the malicious class outright rather "
                    "than relying on a gadget already on the classpath. Java middleware of this "
                    "kind is a prime initial-access and lateral-movement target, and a single "
                    "compromised RMI host frequently becomes the staging point for wider internal "
                    "compromise or ransomware deployment."),
                remediation=(
                    "Do not expose RMI registries to untrusted networks: bind them to `127.0.0.1` "
                    "(or the management interface only) and enforce a host firewall / network ACL "
                    "so only intended clients reach 1099/1098. Disable remote class loading with "
                    "`-Djava.rmi.server.useCodebaseOnly=true` (the default on current JVMs) so the "
                    "server never fetches classes from an attacker-supplied codebase. Apply a JEP "
                    "290 deserialization filter via `-Djdk.serialFilter` (or a programmatic "
                    "`ObjectInputFilter`) to allow-list only the classes the application "
                    "legitimately deserializes and reject everything else, and remove outdated "
                    "gadget libraries such as vulnerable Commons-Collections from the classpath. "
                    "Where RMI or JMX must stay reachable, require TLS with client authentication "
                    "(JMX over SSL with password and registry auth) and keep the JVM and "
                    "application patched; as defence in depth, run the JVM under a least-privilege "
                    "service account and monitor for the unexpected outbound connections that "
                    "remote class loading would generate."),
                evidence=(self.grab(out, "rmi-vuln-classloader") if classloader_vuln
                          else self.grab(out, "rmi-dumpregistry")) or out[:400],
                references=[
                    "https://nmap.org/nsedoc/scripts/rmi-vuln-classloader.html",
                    "https://cwe.mitre.org/data/definitions/502.html",
                    "https://openjdk.org/jeps/290",
                ],
            ))

        if not findings:
            self.log(f"{loc} rmi: no issues detected")
        return findings


class WebLogicModule(BaseModule):
    name = "weblogic"
    ports = [7001, 7002]
    proto = "tcp"
    service_hints = ["weblogic", "t3"]

    NSE = "weblogic-t3-info"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; WebLogic checks skipped")
            return findings

        out = self.nmap(svc, scripts=self.NSE).out
        haystack = out + " " + (svc.name or "") + " " + (svc.banner or "")

        # Emit only when WebLogic / the T3 protocol is actually observed.
        detected = bool(re.search(r"weblogic|\bT3\b|t3-info|WebLogic Server", haystack, re.I))
        if detected:
            ver = ""
            m = re.search(r"WebLogic[^\d]{0,20}(\d+\.\d+(?:\.\d+){0,3})", haystack, re.I)
            if m:
                ver = m.group(1)
            findings.append(self.finding(
                svc,
                title="Oracle WebLogic Exposed (T3/Admin)",
                description=(
                    "An Oracle WebLogic Server -- Oracle's flagship Java EE application server -- "
                    "is exposed on the network with its proprietary T3 remote protocol and/or the "
                    "administration console reachable from untrusted hosts"
                    + (f" (detected version {ver})." if ver else ".")
                    + " The T3 protocol carries native Java serialized objects, and both T3 and "
                    "the admin console have a long, well-documented history of unauthenticated "
                    "deserialization (CWE-502) and authentication-bypass flaws that chain to "
                    "remote code execution -- CVE-2015-4852, CVE-2017-10271, CVE-2019-2725 and "
                    "CVE-2020-14882 among many others. T3 accepts and deserializes objects before "
                    "authentication, so a single crafted packet to the listen port can trigger a "
                    "gadget chain on the server, while the console has repeatedly been bypassed by "
                    "path-traversal tricks that reach privileged internal handlers without valid "
                    "credentials. Oracle's quarterly patch cadence means unpatched instances are "
                    "common, so an exposed instance -- whether out of date or merely unhardened -- "
                    "should be treated as remotely exploitable to full server compromise."),
                cwe="CWE-502: Deserialization of Untrusted Data",
                cvss_score=8.1,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Identify the service: run `nmap -p {svc.port} -sV {svc.ip}` and confirm it "
                    "is fingerprinted as Oracle WebLogic Server / T3 rather than plain HTTP.",
                    f"Confirm the T3 protocol and version: run `nmap -p {svc.port} --script "
                    f"weblogic-t3-info {svc.ip}` and observe the T3 handshake response disclosing "
                    "the WebLogic build number.",
                    f"Check administration-console exposure: browse to "
                    f"`http{'s' if svc.port == 7002 else ''}://{svc.ip}:{svc.port}/console` and "
                    "confirm the WebLogic Server Administration Console login page loads for an "
                    "anonymous, off-management-network client.",
                    "Correlate the reported build against the WebLogic RCE lineage -- "
                    "CVE-2017-10271 (WLS Security XMLDecoder), CVE-2019-2725 (async `wls-wsat` "
                    "deserialization), CVE-2020-2555 (T3/IIOP deserialization) and "
                    "CVE-2020-14882/14883 (console path-traversal auth-bypass RCE) -- to determine "
                    "which apply.",
                    f"Gauge blast radius without exploiting: verify the listen port answers from "
                    f"other segments with `nc -vz {svc.ip} {svc.port}`, and establish whether T3 "
                    "and the console should be reachable outside a management network at all.",
                    "Detection and version mapping only: enumerate the applicable CVEs and, if "
                    "needed, use a read-only version/vulnerability checker; do NOT send T3 "
                    "deserialization gadgets or console auth-bypass exploit requests against a "
                    "production server.",
                ],
                impact=(
                    "An unauthenticated attacker who can reach the T3 listen port or the admin "
                    "console can typically execute arbitrary code as the operating-system account "
                    "running WebLogic -- frequently a privileged service account -- by sending a "
                    "single deserialization payload or by walking a console path-traversal bypass "
                    "to a privileged handler. That grants a shell on the application server and "
                    "full control of every application it hosts, exposing customer data, deployed "
                    "application source and configuration, and the database credentials WebLogic "
                    "uses. Because WebLogic middleware is usually deployed deep inside the "
                    "environment with trusted routes to databases, message queues and other "
                    "back-end systems, the compromised host becomes an ideal pivot for lateral "
                    "movement across the internal network. WebLogic deserialization flaws are "
                    "actively and widely exploited in the wild -- including by ransomware and "
                    "cryptomining crews -- so an exposed instance is a high-probability breach "
                    "point rather than a theoretical one."),
                remediation=(
                    "Apply the current Oracle Critical Patch Update immediately and stay on the "
                    "quarterly CPU cadence, since the T3 and console RCE flaws are fixed only by "
                    "patching. Restrict the T3/T3S listen ports to a dedicated management network "
                    "with a host firewall / network ACL, and enable WebLogic connection filtering "
                    "by configuring `weblogic.security.net.ConnectionFilterImpl` to allow T3/T3S "
                    "only from specific trusted admin hosts (or to block T3/T3S outright where it "
                    "is not needed). Take the administration console off untrusted networks "
                    "entirely -- bind it to an internal admin interface, and where the console is "
                    "not required disable it (`-Dweblogic.console.enabled=false`) or undeploy it. "
                    "As defence in depth, remove the vulnerable `wls-wsat` / "
                    "`bea_wls9_async_response` web services if unused, run WebLogic under a "
                    "least-privilege account, and monitor the listen ports for anomalous T3 "
                    "traffic and console path-traversal patterns."),
                evidence=self.grab(out, "weblogic") or self.grab(out, "t3") or out[:400],
                references=[
                    "https://nvd.nist.gov/vuln/detail/CVE-2020-14882",
                    "https://nvd.nist.gov/vuln/detail/CVE-2017-10271",
                    "https://www.oracle.com/security-alerts/",
                ],
            ))

        if not findings:
            self.log(f"{loc} weblogic: no issues detected")
        return findings
