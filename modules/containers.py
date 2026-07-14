"""Container / orchestration services: Docker Engine API, Docker Registry, Kubernetes.

Detection/validation only. These checks read metadata over HTTP(S) with curl
(or nmap NSE where available) to prove that a container control-plane is exposed
without authentication. They never create/start containers, never push images,
and never call exec/run endpoints — only read-only version/catalog/listing
endpoints are queried.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule

_UA = "NetPentestSweep"


def _curl(mod: BaseModule, url: str, timeout: int = 25) -> str:
    """Read-only HTTP(S) GET via curl. `-k` tolerates self-signed TLS. Returns stdout."""
    r = mod.sh(["curl", "-sk", "--max-time", "15", "-A", _UA, url], timeout=timeout)
    return r.out or ""


# Markers that identify a Docker Engine /version (JSON) or nmap docker-version banner.
_DOCKER_RE = re.compile(
    r'"ApiVersion"|"KernelVersion"|"GitCommit"|"GoVersion"|Docker version|Docker\s+\d',
    re.I)


class DockerAPIModule(BaseModule):
    name = "docker"
    ports = [2375, 2376]
    proto = "tcp"
    service_hints = ["docker"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        host = f"{svc.ip}:{svc.port}"

        if not (self.have("curl") or self.have("nmap")):
            self.note(svc, "curl/nmap not installed; Docker Engine API check skipped")
            return findings

        # 2376 conventionally speaks TLS, 2375 plaintext — try the likely scheme
        # first and fall back to the other so a mis-mapped daemon is still caught.
        scheme = "https" if svc.port == 2376 else "http"
        alt = "http" if scheme == "https" else "https"

        ver = ""
        if self.have("curl"):
            ver = _curl(self, f"{scheme}://{host}/version")
            if not _DOCKER_RE.search(ver):
                ver2 = _curl(self, f"{alt}://{host}/version")
                if _DOCKER_RE.search(ver2):
                    scheme, ver = alt, ver2

        # Fall back to nmap docker-version NSE if curl was unavailable/unhelpful.
        if not _DOCKER_RE.search(ver) and self.have("nmap"):
            nout = self.nmap(svc, scripts="docker-version").out
            if _DOCKER_RE.search(nout):
                ver = nout

        if _DOCKER_RE.search(ver):
            info = _curl(self, f"{scheme}://{host}/info") if self.have("curl") else ""
            evidence = self.grab(ver, "ApiVersion") or self.grab(ver, "Version") or ver[:600]
            if info:
                evidence = (evidence + "\n" + (self.grab(info, "ServerVersion")
                                               or self.grab(info, "Containers")
                                               or info[:400])).strip()
            findings.append(self.finding(
                svc,
                title="Unauthenticated Docker Engine API (Remote Code Execution)",
                description=(
                    "The Docker Engine ships a full-control REST API — the same interface "
                    "the `docker` CLI drives — that on this port is reachable over the "
                    "network with no authentication and no enforced client-certificate TLS, "
                    "because the daemon was started listening on a TCP socket (for example "
                    "`-H tcp://0.0.0.0:2375`) without the `--tlsverify` client-auth flags. "
                    "Docker implements no login on this API by design: it treats API and "
                    "socket access as equivalent to root on the host, so publishing the TCP "
                    "endpoint gives anyone who can reach it the same power as a local root "
                    "shell. The service confirmed the exposure by returning host and daemon "
                    "metadata to unauthenticated `GET /version` and `/info` requests. Because "
                    "the API exposes `/containers/create` and `/containers/<id>/start` with a "
                    "`Privileged`/`Binds` specification, an attacker can request a container "
                    "that bind-mounts the host root filesystem and then read or write any "
                    "host file — SSH keys, `/etc/shadow`, cron jobs, systemd units — or "
                    "chroot into it, achieving root-level remote command execution and escape "
                    "onto the underlying host and every co-located container. The daemon runs "
                    "as root, so no privilege boundary remains once the API is reachable. "
                    "This test issued only read-only GET requests and created no container."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Confirm a Docker daemon is listening on the port: "
                    f"`nmap -p {svc.port} -sV {svc.ip}` fingerprints the service as the Docker "
                    "Engine and reports its API version.",
                    f"Request the version endpoint with no credentials or client certificate: "
                    f"`curl -sk {scheme}://{host}/version`. A JSON body containing "
                    "`ApiVersion`, `KernelVersion`, and `GitCommit` proves the API answers "
                    "unauthenticated requests.",
                    f"Read host and daemon state: `curl -sk {scheme}://{host}/info` and observe "
                    "`ServerVersion`, `Containers`, `Images`, and `OperatingSystem`, confirming "
                    "full read visibility into the engine.",
                    f"Gauge blast radius without exploiting: "
                    f"`curl -sk {scheme}://{host}/containers/json` returns every running "
                    "container with its image, ports, and bind mounts, showing which host paths "
                    "and workloads an attacker could reach (read-only listing only — do NOT "
                    "create, start, or exec into containers).",
                    f"Corroborate with the dedicated probe: "
                    f"`nmap -p {svc.port} --script docker-version {svc.ip}` independently reports "
                    "the daemon version over the open API, ruling out a source-IP allowlist quirk.",
                ],
                impact=(
                    "A reachable Docker Engine API is equivalent to unauthenticated root remote "
                    "code execution on the host. An attacker on the internal network can create "
                    "a privileged container that mounts the host's `/`, then write an SSH "
                    "`authorized_keys` entry, a SUID binary, or a cron/systemd unit to take over "
                    "the host as root within seconds. From that foothold they can read every "
                    "image and its embedded secrets, dump the environment variables and mounted "
                    "secrets of all running containers, and harvest credentials to pivot "
                    "laterally. Container hosts routinely hold registry pull credentials, cloud "
                    "instance-metadata access, and CI/CD tokens, so a single exposed daemon "
                    "frequently escalates into compromise of the whole container fleet, the "
                    "build pipeline, and any connected cloud accounts."),
                remediation=(
                    "Never publish the Docker daemon on 2375, which is plaintext and "
                    "unauthenticated: remove any `-H tcp://0.0.0.0:2375` from the daemon flags "
                    "or the `hosts` array in `/etc/docker/daemon.json` and bind only to the "
                    "local unix socket (`/var/run/docker.sock`) or 127.0.0.1. If remote "
                    "management is genuinely required, expose 2376 with mutual TLS — start the "
                    "daemon with `--tlsverify --tlscacert --tlscert --tlskey`, issue a "
                    "per-client certificate from a private CA, and reject any client without a "
                    "valid cert. Firewall the port to a small set of management and "
                    "orchestration hosts, and prefer an authenticated, RBAC-enforcing "
                    "orchestration layer (Kubernetes, Nomad, or Swarm with TLS) over exposing "
                    "the raw daemon. Enable the daemon's API access logging and alert on "
                    "`/containers/create` calls that request `Privileged`, host bind mounts, or "
                    "`PidMode: host`."),
                evidence=evidence,
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://docs.docker.com/engine/security/protect-access/",
                    "https://docs.docker.com/engine/security/#docker-daemon-attack-surface",
                ],
            ))
        else:
            self.log(f"{host} docker: no unauthenticated Engine API detected")
        return findings


class DockerRegistryModule(BaseModule):
    name = "docker_registry"
    ports = [5000]
    proto = "tcp"
    service_hints = ["docker-registry"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        host = f"{svc.ip}:{svc.port}"

        if not self.have("curl"):
            self.note(svc, "curl not installed; Docker Registry check skipped")
            return findings

        # Prefer https, fall back to http; the /v2/_catalog endpoint is the disclosure.
        catalog = ""
        scheme = "https"
        for s in ("https", "http"):
            out = _curl(self, f"{s}://{host}/v2/_catalog")
            if re.search(r'"repositories"\s*:', out):
                catalog, scheme = out, s
                break

        if catalog:
            evidence = self.grab(catalog, "repositories") or catalog[:600]
            findings.append(self.finding(
                svc,
                title="Exposed Docker Registry (Image Catalog Disclosure)",
                description=(
                    "This service runs the Docker Registry (CNCF Distribution) v2 HTTP API "
                    "with anonymous access enabled — an unauthenticated GET to /v2/_catalog "
                    "returned the full list of hosted image repositories. The v2 API is a "
                    "content-addressable store: /v2/ advertises the API, /v2/_catalog "
                    "enumerates repositories, /v2/<repo>/tags/list enumerates tags, and the "
                    "/v2/<repo>/manifests/<ref> and blob endpoints let a client pull every "
                    "layer of any image. None of these read paths require a token here because "
                    "no htpasswd basic-auth realm or token/bearer auth server is configured — "
                    "the registry answered without a 401 and a `WWW-Authenticate: Bearer` "
                    "challenge. Because container images are just stacked tar layers, anyone "
                    "who can reach this endpoint can pull and unpack them offline with "
                    "`docker pull`, `skopeo copy`, or direct blob fetches. Images routinely "
                    "bake application source, `.env` and config files, database and cloud "
                    "credentials, private keys, and internal hostnames into their layers and "
                    "build history, so an open registry is a direct, low-noise path to secret "
                    "disclosure and onward compromise."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm the v2 API is live and unauthenticated: "
                    f"`curl -sk {scheme}://{host}/v2/` returns HTTP 200 with a "
                    "`Docker-Distribution-Api-Version: registry/2.0` header and no "
                    "`WWW-Authenticate` challenge, showing no auth realm is enforced.",
                    f"Enumerate every repository anonymously: "
                    f"`curl -sk {scheme}://{host}/v2/_catalog` and observe the `repositories` "
                    "array listing all hosted images.",
                    f"List the tags of a repository read-only: "
                    f"`curl -sk {scheme}://{host}/v2/<repo>/tags/list` to see the available "
                    "versions of an image.",
                    f"Prove that layers are pullable by retrieving a manifest: "
                    f"`curl -sk -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' "
                    f"{scheme}://{host}/v2/<repo>/manifests/latest` returns the blob digests the "
                    "image is built from.",
                    "Gauge exposure by pulling one image and unpacking its layers offline — e.g. "
                    "`skopeo copy --src-tls-verify=false docker://<registry>/<repo>:latest "
                    "dir:/tmp/img`, then grep the extracted filesystem for `.env` files, private "
                    "keys, and credentials (read-only enumeration only; do NOT push, tag, or "
                    "overwrite images).",
                ],
                impact=(
                    "Every image in the registry, and everything baked into its layers, is "
                    "readable by any host on the network. An attacker can pull and unpack images "
                    "to recover application source, embedded database and cloud credentials, API "
                    "keys, TLS private keys, and internal architecture details, then replay "
                    "those secrets against the real systems they belong to. Leaked registry or "
                    "cloud credentials frequently unlock the build pipeline and production "
                    "infrastructure, turning image disclosure into full environment compromise. "
                    "If the registry additionally permits anonymous push — a common companion "
                    "misconfiguration not exercised here — an attacker could replace a legitimate "
                    "tag with a backdoored image and have it deployed across the fleet on the "
                    "next pull."),
                remediation=(
                    "Put authentication in front of every /v2/ request: configure the registry's "
                    "`auth` block for htpasswd (bcrypt) basic auth for small setups, or a "
                    "token/bearer auth server (Docker token auth, Harbor, or an OIDC-backed "
                    "proxy) for production, so unauthenticated catalog and pull requests receive "
                    "a 401 with a `WWW-Authenticate: Bearer` challenge. Terminate the registry "
                    "only over TLS and restrict reachability to CI/CD runners and orchestration "
                    "nodes via firewall or security-group rules rather than exposing it to the "
                    "internal LAN at large. Treat any secret found in an existing image as "
                    "compromised — rotate those credentials and rebuild the images so secrets "
                    "are injected at runtime (mounted secrets or build `--secret`) instead of "
                    "committed into layers. Enable registry access logging and alert on catalog "
                    "enumeration and pulls from unexpected source addresses."),
                evidence=evidence,
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://distribution.github.io/distribution/spec/api/",
                    "https://distribution.github.io/distribution/about/configuration/#auth",
                ],
            ))
        else:
            self.log(f"{host} docker_registry: no open v2 catalog detected")
        return findings


class KubernetesModule(BaseModule):
    name = "kubernetes"
    ports = [6443, 8443, 10250, 10255]
    proto = "tcp"
    service_hints = ["kube", "kubernetes", "kubelet"]

    _APISERVER_PORTS = (6443, 8443)
    _KUBELET_PORTS = (10250, 10255)

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        host = f"{svc.ip}:{svc.port}"

        if not self.have("curl"):
            self.note(svc, "curl not installed; Kubernetes check skipped")
            return findings

        if svc.port in self._APISERVER_PORTS:
            self._check_apiserver(svc, host, findings)
        elif svc.port in self._KUBELET_PORTS:
            self._check_kubelet(svc, host, findings)

        if not findings:
            self.log(f"{host} kubernetes: no anonymous API/kubelet access detected")
        return findings

    def _check_apiserver(self, svc, host, findings):
        api = _curl(self, f"https://{host}/api")
        # Anonymous access is confirmed only when the API group list comes back and
        # the response is NOT an anonymous-forbidden / unauthorized error.
        allowed = bool(re.search(r'"kind"\s*:\s*"APIVersions"|serverAddressByClientCIDRs'
                                 r'|"versions"\s*:\s*\[', api))
        denied = bool(re.search(r'"reason"\s*:\s*"Forbidden"|system:anonymous|Unauthorized',
                                api, re.I))
        if not (allowed and not denied):
            return
        version = _curl(self, f"https://{host}/version")
        evidence = ((self.grab(version, "gitVersion") or version[:300]) + "\n"
                    + (self.grab(api, "APIVersions") or api[:400])).strip()
        findings.append(self.finding(
            svc,
            title="Anonymous Kubernetes API / Kubelet Access",
            description=(
                "The kube-apiserver accepts anonymous requests: an unauthenticated GET to "
                "/api returned the API group list (`kind: APIVersions`) rather than a "
                "401/403, and the response carried no `system:anonymous` Forbidden error. By "
                "default the API server runs with `--anonymous-auth=true`, which maps every "
                "credential-less request to the user `system:anonymous` in the group "
                "`system:unauthenticated`; those identities are only as harmless as the RBAC "
                "bindings attached to them. If a ClusterRoleBinding grants `system:anonymous`, "
                "`system:unauthenticated`, or the catch-all `system:authenticated` group any "
                "read (or worse, write) verbs — a frequent side effect of overly broad "
                "`cluster-admin` or dashboard bindings — an unauthenticated attacker can list "
                "and read namespaces, pods, configmaps, secrets, and service-account tokens "
                "across the cluster. Reading a single service-account token, or a secret "
                "holding cloud or registry credentials, is typically enough to re-authenticate "
                "to the API with real privileges and escalate. This check queried only "
                "read-only discovery endpoints and created no resources."),
            cwe="CWE-306: Missing Authentication for Critical Function",
            cvss_score=9.1,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            steps=[
                "Confirm the endpoint is a Kubernetes API server rather than a generic "
                "HTTPS service — its TLS certificate is issued for `kubernetes` / "
                "`kube-apiserver`, and the paths below answer with Kubernetes JSON carrying "
                "an `apiVersion`/`kind` envelope.",
                f"Read the server version with no credentials: "
                f"`curl -sk https://{host}/version` and observe the `gitVersion`, confirming "
                "the API server answers anonymous requests.",
                f"Request the API group discovery endpoint: `curl -sk https://{host}/api` and "
                "observe a body of `kind: APIVersions` rather than a `Forbidden` / "
                "`system:anonymous` error, confirming anonymous auth is enabled.",
                f"Test what the anonymous identity can actually read: "
                f"`curl -sk https://{host}/api/v1/namespaces/default/pods` — a returned "
                "PodList (not a 403) shows the anonymous/unauthenticated groups are bound to "
                "read verbs (read-only; do NOT create resources or exec into pods).",
                f"Gauge the worst case read-only: `curl -sk https://{host}/api/v1/secrets`; if "
                "secrets or service-account tokens come back, treat them as compromised and "
                "confirm the offending grant with "
                "`kubectl auth can-i --list --as=system:anonymous`.",
            ],
            impact=(
                "An attacker with no credentials can enumerate the cluster's resources and, "
                "wherever the anonymous/unauthenticated groups hold read verbs, exfiltrate "
                "secrets and service-account tokens. A single readable service-account token, "
                "or a secret holding cloud, database, or registry credentials, lets the "
                "attacker re-authenticate to the API server (or the underlying cloud) with "
                "real, often highly privileged, rights. From there they can schedule pods on "
                "any node, mount host paths to break out onto the nodes, and read every "
                "workload's secrets — escalating from an anonymous network position to full "
                "cluster and node compromise. Kubernetes clusters typically front production "
                "workloads and CI/CD, so this commonly cascades into compromise of the "
                "applications and data the cluster runs."),
            remediation=(
                "Disable anonymous authentication on the API server by setting "
                "`--anonymous-auth=false` (re-enable it only narrowly if a health probe such "
                "as `/healthz` genuinely needs it, gated by RBAC). Audit RBAC and remove any "
                "ClusterRoleBinding or RoleBinding that grants verbs to `system:anonymous`, "
                "`system:unauthenticated`, or the broad `system:authenticated` group, applying "
                "least privilege so every principal holds only the access it needs. Require "
                "authenticated clients via client certificates, OIDC, or service-account "
                "tokens, enable the audit log to record anonymous attempts, and restrict the "
                "API server's listener to management networks with network policy or firewall "
                "rules. Run a benchmark such as `kube-bench` to catch these authn/authz "
                "misconfigurations continuously."),
            evidence=evidence,
            references=[
                "https://cwe.mitre.org/data/definitions/306.html",
                "https://kubernetes.io/docs/reference/access-authn-authz/authentication/#anonymous-requests",
                "https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
            ],
        ))

    def _check_kubelet(self, svc, host, findings):
        scheme = "http" if svc.port == 10255 else "https"
        pods = _curl(self, f"{scheme}://{host}/pods")
        if not re.search(r'"kind"\s*:\s*"PodList"', pods):
            return
        readonly = svc.port == 10255
        evidence = self.grab(pods, "PodList") or pods[:600]
        findings.append(self.finding(
            svc,
            title="Anonymous Kubernetes API / Kubelet Access",
            description=(
                f"The kubelet — the per-node agent that manages containers — exposes its "
                f"HTTP API on port {svc.port} with anonymous access enabled: an "
                "unauthenticated GET to /pods returned the node's full PodList. "
                + ("Port 10255 is the deprecated read-only kubelet port, which serves node "
                   "and pod state over plaintext HTTP with no authentication whatsoever. Its "
                   "/pods, /spec, and /metrics endpoints disclose every pod's full spec — "
                   "container images, command lines, environment variables (frequently "
                   "carrying database and API credentials), and the names and mount paths of "
                   "every secret and service-account token projected into the pods — to "
                   "anyone who can reach the port."
                   if readonly else
                   "Port 10250 is the kubelet's primary API, which is meant to require "
                   "authentication and authorization; here anonymous auth is enabled "
                   "(`--anonymous-auth=true` with no Webhook authorizer), so credential-less "
                   "callers reach not only the read-only /pods and /spec views but also the "
                   "state-changing /run/<ns>/<pod>/<container> and /exec endpoints that "
                   "execute arbitrary commands inside any pod on the node. This check queried "
                   "only the read-only /pods endpoint and performed no /run or /exec.")),
            cwe="CWE-306: Missing Authentication for Critical Function",
            cvss_score=9.1,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            steps=[
                f"Confirm a kubelet is listening on the port: "
                f"`nmap -p {svc.port} -sV {svc.ip}` fingerprints the kubelet API.",
                f"List the node's pods with no credentials: `curl -sk {scheme}://{host}/pods` "
                "and observe a `kind: PodList` document enumerating pod names, namespaces, "
                "containers, images, and environment variables — proving anonymous access.",
                "Confirm authentication is genuinely absent rather than source-IP allowlisted "
                "by re-issuing the same request with no bearer token and no client certificate "
                "(and, where possible, from a second source host); an identical PodList "
                "response confirms the kubelet requires no credentials.",
                "Comb the returned PodList for exposure: extract the `env` values, the "
                "`volumeMounts` of type `secret`, and any `serviceAccountName` / projected "
                "token mounts to identify which credentials each pod carries and could leak."
                + ("" if readonly else
                   " Note that on port 10250 the /run/<namespace>/<pod>/<container> and /exec "
                   "endpoints accept the same anonymous session and would execute arbitrary "
                   "commands inside any pod — confirm only that they are reachable and do NOT "
                   "invoke them."),
            ],
            impact=(
                "Any host on the network can read this node's complete pod inventory — "
                "container images, command-line arguments, and the environment variables and "
                "mounted secrets/service-account tokens of every workload on the node. Those "
                "environment variables and projected tokens routinely contain database "
                "passwords, API keys, and Kubernetes service-account credentials, which an "
                "attacker replays to authenticate to the API server and backend services with "
                "the workloads' own identities. Even without command execution, this hands an "
                "attacker a curated map of the node's sensitive workloads and a set of live "
                "credentials to pivot with. "
                + ("" if readonly else
                   "Because port 10250 additionally exposes the anonymous /run and /exec "
                   "endpoints here, an attacker can execute arbitrary commands inside any pod "
                   "on the node, read its service-account token directly, and use the node's "
                   "kubelet identity to escalate — turning read-only disclosure into container "
                   "and node takeover and lateral movement across the cluster.")),
            remediation=(
                "Disable anonymous kubelet authentication (`--anonymous-auth=false`) and "
                "enforce authorization with the API server as the decision point "
                "(`--authorization-mode=Webhook`) so every request must present a valid "
                "credential and pass a SubjectAccessReview. Turn off the deprecated read-only "
                "port entirely (`--read-only-port=0`, the default in current releases). "
                "Firewall kubelet ports 10250 and 10255 so only the control plane and "
                "management hosts can reach them, and prefer setting these flags through the "
                "`KubeletConfiguration` file so they survive upgrades. Monitor kubelet access "
                "logs for anonymous /pods, /run, and /exec requests and alert on them."),
            evidence=evidence,
            references=[
                "https://cwe.mitre.org/data/definitions/306.html",
                "https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/",
                "https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/",
            ],
        ))
