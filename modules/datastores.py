"""Search / analytics / cache datastores.

Detection-only, read-only checks for commonly-unauthenticated data stores:
Elasticsearch, Kibana, Apache CouchDB, InfluxDB, Memcached and Cassandra.

Everything here observes real tool output (curl / nmap NSE) or a single
read-only protocol query (memcached ``stats`` / ``version`` over a stdlib
socket) before emitting a finding. No data is written, mutated or deleted and
no exploit payloads are sent.
"""
from __future__ import annotations

import re
import socket
from typing import List

from core.finding import Finding
from modules.base import BaseModule

# Ports that are TLS-wrapped by default; curl starts with https for these.
_TLS_PORTS = {6984, 8443}

_CWE_306 = "CWE-306: Missing Authentication for Critical Function"


# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #
def _grab(text: str, marker: str, span: int = 700) -> str:
    """Return a slice of tool output around a marker for evidence blocks."""
    idx = text.lower().find(marker.lower())
    if idx == -1:
        return ""
    return text[max(0, idx - 40): idx + span].strip()


def _status_200(out: str) -> bool:
    return bool(re.search(r"HTTP/\S+\s+200", out))


def _auth_required(out: str) -> bool:
    """True when the HTTP response indicates authentication is enforced."""
    return bool(re.search(
        r"HTTP/\S+\s+40[13]|WWW-Authenticate|security_exception|"
        r"missing authentication credentials|\"error\"\s*:\s*\"unauthorized\"|"
        r"Authentication required|authorization failed|"
        r"unable to parse authentication|\"statusCode\"\s*:\s*40[13]|"
        r"\"status\"\s*:\s*40[13]",
        out, re.I))


def _body(out: str) -> str:
    """Best-effort split of an HTTP response into just its body."""
    for sep in ("\r\n\r\n", "\n\n"):
        if sep in out:
            return out.split(sep, 1)[1]
    return out


def _http(mod: BaseModule, ip: str, port: int, path: str,
          tls: bool = False, timeout: int = 20) -> str:
    """GET ip:port/path with curl (-i, -k). Retries the other scheme once
    if the first attempt did not yield an HTTP response."""
    if not mod.have("curl"):
        return ""
    scheme = "https" if tls else "http"
    r = mod.sh(["curl", "-s", "-i", "-k", "--connect-timeout", "8",
                "--max-time", str(timeout),
                f"{scheme}://{ip}:{port}{path}"], timeout=timeout + 15)
    out = r.out or ""
    if "HTTP/" not in out:
        alt = "http" if tls else "https"
        r2 = mod.sh(["curl", "-s", "-i", "-k", "--connect-timeout", "8",
                     "--max-time", str(timeout),
                     f"{alt}://{ip}:{port}{path}"], timeout=timeout + 15)
        if "HTTP/" in (r2.out or ""):
            return r2.out
    return out


def _tcp_stats(ip: str, port: int, timeout: int = 6) -> str:
    """Send a read-only memcached ``stats`` command over TCP and return the
    text response (empty string on any socket error)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"stats\r\n")
            data = b""
            while len(data) < 65536:
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
                if b"END" in data or b"ERROR" in data:
                    break
            return data.decode("utf-8", "replace")
    except OSError:
        return ""


def _udp_stats(ip: str, port: int, timeout: int = 3):
    """Send ONE read-only memcached ``stats`` request over UDP and measure the
    amplification. Returns (text, request_len, response_len)."""
    # memcached UDP frame header: request-id, sequence, total-datagrams, reserved.
    header = b"\x00\x00\x00\x00\x00\x01\x00\x00"
    pkt = header + b"stats\r\n"
    resp = b""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(pkt, (ip, port))
            while len(resp) < 65536:
                try:
                    chunk, _ = s.recvfrom(65535)
                except socket.timeout:
                    break
                if not chunk:
                    break
                resp += chunk
                if b"END" in resp:
                    break
        finally:
            s.close()
    except OSError:
        return "", len(pkt), 0
    return resp.decode("utf-8", "replace"), len(pkt), len(resp)


# --------------------------------------------------------------------------- #
# Elasticsearch (9200 REST / 9300 transport)
# --------------------------------------------------------------------------- #
class ElasticsearchModule(BaseModule):
    name = "elasticsearch"
    ports = [9200, 9300]
    proto = "tcp"
    service_hints = ["elasticsearch"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("curl"):
            self.note(svc, "curl not installed; Elasticsearch checks skipped")
            return findings

        tls = svc.port in _TLS_PORTS
        root = _http(self, svc.ip, svc.port, "/", tls=tls)
        indices = _http(self, svc.ip, svc.port, "/_cat/indices?v", tls=tls)

        is_es = bool(re.search(r'"cluster_name"|"lucene_version"|You Know, for Search',
                               root, re.I))
        has_indices = bool(re.search(r"health\s+status\s+index",
                                     _body(indices), re.I)) or bool(
            re.search(r"^\s*(green|yellow|red)\s+(open|close)\s+\S+",
                      _body(indices), re.I | re.M))
        unauth = (is_es or has_indices) and not _auth_required(root) \
            and not _auth_required(indices)

        if unauth:
            findings.append(self.finding(
                svc,
                title="Unauthenticated Elasticsearch (Data Exposure)",
                description=(
                    "Elasticsearch exposes a fully CRUD-capable RESTful HTTP API on 9200 and "
                    "a binary transport protocol on 9300 for inter-node clustering. Whenever "
                    "the Elastic Stack security features (formerly X-Pack security) are "
                    "disabled — the default on older free-tier builds and any node where "
                    "`xpack.security.enabled` is off — the API performs no authentication or "
                    "authorization and every request executes with unconstrained superuser "
                    "rights. This probe retrieved the cluster banner from `/` (cluster_name, "
                    "Lucene/ES version) and/or an index listing from `_cat/indices` with no "
                    "credentials and no security_exception, proving the security realm is not "
                    "engaged. An unauthenticated attacker can therefore search and read every "
                    "document via `_search`, create or overwrite documents, delete entire "
                    "indices with a single `DELETE /index` call, and on versions with dynamic "
                    "scripting enabled execute Painless/Groovy scripts. The leaked version "
                    "string also maps the node to known CVEs, and clusters left in this state "
                    "have been systematically wiped and ransomed by automated bots."),
                cwe=_CWE_306,
                cvss_score=9.1,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                steps=[
                    f"Confirm the port is open: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Query the root endpoint: `curl -sk http://{svc.ip}:{svc.port}/`.",
                    "Observe the cluster_name and version banner returned with HTTP 200 and "
                    "no security_exception, which confirms the security realm is disabled.",
                    f"List indices: `curl -sk 'http://{svc.ip}:{svc.port}/_cat/indices?v'`.",
                    "Observe the index list (health/status/index/docs.count columns) returned "
                    "without authentication, confirming readable stored data.",
                    f"Gauge blast radius read-only: `curl -sk 'http://{svc.ip}:{svc.port}"
                    f"/_cluster/health?pretty'` and `curl -sk 'http://{svc.ip}:{svc.port}"
                    "/_cat/count'` to size node and document counts. Do NOT read document "
                    "bodies or run any write/delete call on a production cluster.",
                ],
                impact=(
                    "An attacker with no credentials can run `GET /_search` across every "
                    "index to exfiltrate the full document corpus — typically application "
                    "records, PII, logs and audit trails — then issue `DELETE` calls to "
                    "destroy indices or drop a ransom note, exactly the pattern behind the "
                    "\"Meow\" and earlier Elasticsearch mass-wipe campaigns. Documents "
                    "frequently cache secrets (API keys, JWTs, internal hostnames, database "
                    "connection strings) that enable lateral movement into the applications "
                    "feeding the cluster. On nodes with dynamic scripting or vulnerable "
                    "versions, script execution can escalate to remote code execution on the "
                    "host. Because the 9300 transport port trusts cluster members, an attacker "
                    "who can reach it may also join a rogue node and read replicated shards "
                    "directly."),
                remediation=(
                    "Enable the Elastic Stack security features by setting "
                    "`xpack.security.enabled: true` in `elasticsearch.yml` (on 8.x and current "
                    "7.x this is on by default — do not disable it), then configure "
                    "native/LDAP/SSO realms and least-privilege role-based access instead of "
                    "the built-in superuser. Turn on TLS for both the HTTP layer "
                    "(`xpack.security.http.ssl.enabled: true`) and the transport layer "
                    "(`xpack.security.transport.ssl.enabled: true`) so 9300 requires mutual "
                    "certificate authentication before a node can join. Bind the service with "
                    "`network.host` to a management interface rather than 0.0.0.0, and "
                    "restrict 9200/9300 with host firewalls or security groups to only the "
                    "application tier and admin hosts. Enable audit logging and alert on "
                    "anonymous or superuser API calls, and keep the cluster patched against "
                    "version-specific RCEs."),
                evidence=_grab(_body(indices), "health") or _grab(root, "cluster_name")
                or (_body(root)[:400]),
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://www.elastic.co/guide/en/elasticsearch/reference/current/setting-up-authentication.html",
                    "https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html",
                ],
            ))

        if not findings:
            self.log(f"{loc} elasticsearch: no unauthenticated access detected")
        return findings


# --------------------------------------------------------------------------- #
# Kibana (5601)
# --------------------------------------------------------------------------- #
class KibanaModule(BaseModule):
    name = "kibana"
    ports = [5601]
    proto = "tcp"
    service_hints = ["kibana"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("curl"):
            self.note(svc, "curl not installed; Kibana checks skipped")
            return findings

        tls = svc.port in _TLS_PORTS
        status = _http(self, svc.ip, svc.port, "/api/status", tls=tls)
        root = _http(self, svc.ip, svc.port, "/", tls=tls)

        status_unauth = _status_200(status) and not _auth_required(status) and bool(
            re.search(r'"overall"|"version"\s*:\s*\{|"statuses"', status, re.I))
        ui_unauth = _status_200(root) and not _auth_required(root) and bool(
            re.search(r"kbn-injected-metadata|Loading Kibana|kbn-name", root, re.I))
        unauth = status_unauth or ui_unauth

        if unauth:
            findings.append(self.finding(
                svc,
                title="Unauthenticated Kibana Access",
                description=(
                    "Kibana is the web front-end for Elasticsearch; it proxies queries to "
                    "the backing cluster and, when Elastic Stack security is disabled or no "
                    "`xpack.security` login is configured, serves its entire UI and REST API "
                    "anonymously. This probe received an HTTP 200 with no redirect to "
                    "`/login` from `/api/status` (returning the overall/statuses/version "
                    "health object) and/or the application shell (kbn-injected-metadata, "
                    "\"Loading Kibana\"), confirming no authentication gate is present. "
                    "Because Kibana runs its queries under its own privileged Elasticsearch "
                    "service account, an anonymous visitor inherits that account's read — and "
                    "usually write — access to every index Kibana can reach. The status API "
                    "additionally leaks exact Kibana and Elasticsearch build versions and "
                    "enabled plugins, which an attacker uses to pick version-specific exploits "
                    "(Kibana has a history of prototype-pollution-to-RCE and Timelion/Canvas "
                    "code-execution CVEs). This turns what looks like a read-only dashboard "
                    "into an unauthenticated data-browsing and potential code-execution "
                    "surface."),
                cwe=_CWE_306,
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm the port is open: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Request the status API: `curl -sk http://{svc.ip}:{svc.port}/api/status`.",
                    "Observe an HTTP 200 carrying the cluster/version status object with no "
                    "401 and no redirect to `/login`, confirming anonymous access.",
                    "Note the reported `version.number` for both Kibana and Elasticsearch in "
                    "that response and record it for CVE mapping.",
                    f"Open the UI in a browser: `http://{svc.ip}:{svc.port}/app/kibana` and "
                    "confirm dashboards and saved objects load without a login prompt.",
                    f"Gauge scope read-only: `curl -sk 'http://{svc.ip}:{svc.port}/api/"
                    "saved_objects/_find?type=dashboard'` to count exposed saved objects. Do "
                    "NOT create, edit, or run saved queries against production data.",
                ],
                impact=(
                    "An anonymous attacker on the network can browse every dashboard, saved "
                    "search and visualization, and use Kibana's Discover and Dev Tools console "
                    "to run arbitrary queries against the backing Elasticsearch — reading "
                    "whatever the cluster holds, from application logs and PII to security "
                    "events and business metrics. Because Kibana connects with a privileged "
                    "service account, this frequently extends to modifying or deleting index "
                    "data and saved objects, not just reading them. The leaked version "
                    "fingerprint enables targeting of known Kibana UI-to-RCE chains, which "
                    "would yield code execution on the Kibana host and a pivot into the "
                    "internal network. Secrets surfaced through logs or documents (tokens, "
                    "credentials, hostnames) commonly enable onward compromise of the systems "
                    "that ship data into the stack."),
                remediation=(
                    "Enable Elastic Stack security end-to-end: set `xpack.security.enabled: "
                    "true` on the cluster and configure Kibana with an authentication provider "
                    "plus `xpack.security.encryptionKey` and session settings so every request "
                    "requires a login. Assign users least-privilege Kibana roles and Spaces "
                    "rather than a shared superuser, and front Kibana with an authenticating "
                    "reverse proxy or SSO (SAML/OIDC) for defence in depth. Serve Kibana over "
                    "TLS (`server.ssl.enabled: true`), bind it to a management interface with "
                    "`server.host`, and firewall port 5601 so only intended clients reach it. "
                    "Keep Kibana patched to close known UI-to-RCE issues and monitor access "
                    "logs for anonymous requests."),
                evidence=_grab(status, "overall") or _grab(status, "version")
                or (_body(root)[:400]),
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://www.elastic.co/guide/en/kibana/current/using-kibana-with-security.html",
                ],
            ))

        if not findings:
            self.log(f"{loc} kibana: no unauthenticated access detected")
        return findings


# --------------------------------------------------------------------------- #
# Apache CouchDB (5984 HTTP / 6984 HTTPS)
# --------------------------------------------------------------------------- #
class CouchDBModule(BaseModule):
    name = "couchdb"
    ports = [5984, 6984]
    proto = "tcp"
    service_hints = ["couchdb"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("curl"):
            self.note(svc, "curl not installed; CouchDB checks skipped")
            return findings

        tls = svc.port in _TLS_PORTS or svc.port == 6984
        welcome = _http(self, svc.ip, svc.port, "/", tls=tls)
        alldbs = _http(self, svc.ip, svc.port, "/_all_dbs", tls=tls)

        is_couch = bool(re.search(r'"couchdb"\s*:\s*"Welcome"|CouchDB', welcome, re.I))
        db_body = _body(alldbs).strip()
        listed = _status_200(alldbs) and bool(re.match(r"\[\s*(?:\"|\])", db_body)) \
            and not _auth_required(alldbs)

        if listed or (is_couch and not _auth_required(welcome) and _status_200(welcome)
                      and "_users" in db_body):
            findings.append(self.finding(
                svc,
                title="Unauthenticated Apache CouchDB",
                description=(
                    "Apache CouchDB exposes a document database entirely over an HTTP/JSON "
                    "REST API on 5984 (6984 for TLS). Out of the box a fresh single-node "
                    "instance starts in \"admin party\" mode — no server administrator is "
                    "configured, so every client is implicitly a full admin and can create, "
                    "read, update and delete any database or document with no login. This "
                    "probe confirmed the condition: `GET /_all_dbs` returned the JSON array "
                    "of database names (and/or the `{\"couchdb\":\"Welcome\"}` banner exposed "
                    "the system `_users` database) with HTTP 200 and no "
                    "`{\"error\":\"unauthorized\"}`. Beyond data, an unauthenticated admin can "
                    "write to `_config`, register design documents, and on affected 1.x/2.x "
                    "builds chain CVE-2017-12635 (Erlang/JavaScript JSON parser role "
                    "injection) with CVE-2017-12636 to reach remote code execution as the "
                    "CouchDB user. Because the whole attack surface is plain HTTP verbs, it is "
                    "trivially reachable from any host that can route to the port and is "
                    "heavily targeted by automated ransom bots."),
                cwe=_CWE_306,
                cvss_score=9.1,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                steps=[
                    f"Confirm the port is open: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Query the welcome endpoint: `curl -sk http://{svc.ip}:{svc.port}/` "
                    "and observe the `{\"couchdb\":\"Welcome\"...}` banner, which identifies "
                    "the engine and reports the CouchDB version.",
                    f"List databases: `curl -sk http://{svc.ip}:{svc.port}/_all_dbs`.",
                    "Observe a JSON array of database names returned with HTTP 200 and no "
                    "`{\"error\":\"unauthorized\"}`, confirming anonymous access to the "
                    "database catalogue.",
                    f"Confirm admin-party mode read-only: `curl -sk http://{svc.ip}:{svc.port}"
                    "/_node/_local/_config/admins` returns an empty admins object, meaning no "
                    "server administrator is set.",
                    "Do NOT create, modify, or delete any database or document; confirming "
                    "the listing is sufficient proof.",
                ],
                impact=(
                    "With implicit admin rights an attacker can pull every document from "
                    "every database via `GET /{db}/_all_docs?include_docs=true`, exfiltrating "
                    "whatever the application stores — user records, PII, credentials, and "
                    "session or API tokens. The same rights allow wholesale destruction: a "
                    "single `DELETE /{db}` per database wipes the data, and attackers routinely "
                    "leave a ransom-note document instead, matching the mass CouchDB extortion "
                    "campaigns. On vulnerable 1.6.x/2.x builds the admin-party access chains "
                    "CVE-2017-12635 and CVE-2017-12636 into remote code execution as the "
                    "CouchDB service account, giving a foothold on the host and a pivot deeper "
                    "into the network. Any secrets recovered from documents typically unlock "
                    "the upstream application and other backend systems through credential "
                    "reuse."),
                remediation=(
                    "Immediately leave admin-party mode by creating a server administrator — "
                    "`PUT /_node/<name>/_config/admins/<user>` with a strong password, or set "
                    "`[admins]` in `local.ini` — after which all mutating and system requests "
                    "require authentication. Apply per-database `_security` objects so named "
                    "members and roles receive only the access they need, and disable any "
                    "legacy anonymous read. Bind CouchDB to a management interface (set "
                    "`[chttpd] bind_address` / `[httpd] bind_address` to an internal IP, not "
                    "0.0.0.0), enforce TLS on 6984, and restrict 5984/6984 with host firewalls "
                    "to the application tier. Patch to a current release to close "
                    "CVE-2017-12635/12636 and monitor for anonymous or bulk `_all_docs` / "
                    "`DELETE` activity."),
                evidence=_grab(db_body, "[") or (db_body[:300]) or _grab(welcome, "couchdb"),
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://docs.couchdb.org/en/stable/intro/security.html",
                    "https://nvd.nist.gov/vuln/detail/CVE-2017-12635",
                ],
            ))

        if not findings:
            self.log(f"{loc} couchdb: no unauthenticated access detected")
        return findings


# --------------------------------------------------------------------------- #
# InfluxDB (8086)
# --------------------------------------------------------------------------- #
class InfluxDBModule(BaseModule):
    name = "influxdb"
    ports = [8086]
    proto = "tcp"
    service_hints = ["influxdb"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("curl"):
            self.note(svc, "curl not installed; InfluxDB checks skipped")
            return findings

        tls = svc.port in _TLS_PORTS
        # Read-only query: enumerate databases (no data written/modified).
        query = _http(self, svc.ip, svc.port, "/query?q=SHOW+DATABASES", tls=tls)
        ping = _http(self, svc.ip, svc.port, "/ping", tls=tls)

        unauth = _status_200(query) and not _auth_required(query) and bool(
            re.search(r'"results"\s*:', query))

        if unauth:
            version = ""
            mv = re.search(r"X-Influxdb-Version:\s*(\S+)", ping + query, re.I)
            if mv:
                version = mv.group(1)
            findings.append(self.finding(
                svc,
                title="Unauthenticated InfluxDB Access",
                description=(
                    "InfluxDB exposes an HTTP API on 8086 for writing and querying "
                    "time-series data via InfluxQL (1.x) or Flux and the v2 API. In 1.x "
                    "authentication is off unless `auth-enabled = true` is explicitly set "
                    "under `[http]`, so a default or misconfigured node executes every query "
                    "anonymously. This probe issued a read-only `SHOW DATABASES` query and "
                    "received an HTTP 200 with a populated `results` array and no "
                    "authorization error, confirming anonymous access. With this access an "
                    "attacker can enumerate databases and retention policies, `SELECT` any "
                    "measurement to read the full metric history, and — because the same "
                    "unauthenticated API accepts writes — inject or overwrite points and issue "
                    "`DROP`/`DELETE` to destroy series. The `X-Influxdb-Version` response "
                    "header additionally fingerprints the exact build for CVE matching, and "
                    "time-series stores routinely hold infrastructure, application-performance, "
                    "IoT/OT and business telemetry, making this a direct window into how the "
                    "environment is built and operated."
                    + (f" Reported server version: {version}." if version else "")),
                cwe=_CWE_306,
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm the port is open: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Check reachability and fingerprint the build: `curl -sk -i http://"
                    f"{svc.ip}:{svc.port}/ping` and note the `X-Influxdb-Version` header.",
                    "Run a read-only enumeration query: "
                    f"`curl -sk 'http://{svc.ip}:{svc.port}/query?q=SHOW+DATABASES'`.",
                    "Observe an HTTP 200 with a `results` array listing database names and no "
                    "`authorization failed` / 401, which confirms anonymous query access.",
                    f"Size the exposure read-only: `curl -sk 'http://{svc.ip}:{svc.port}/"
                    "query?q=SHOW+MEASUREMENTS'` and `SHOW RETENTION POLICIES` to gauge how "
                    "much data is stored. Keep strictly to `SHOW`/`SELECT`; do NOT send "
                    "writes, `DROP`, or `DELETE`.",
                ],
                impact=(
                    "An unauthenticated attacker can read the complete history of every "
                    "measurement, exposing exactly the operational telemetry defenders would "
                    "rather keep private — host and container metrics, deployment and traffic "
                    "patterns, sensor/OT readings, and revenue or usage KPIs that reveal "
                    "business activity. The same open API accepts writes, so metrics can be "
                    "forged to hide an intrusion or trigger false alerts, and `DROP DATABASE` "
                    "or `DELETE` calls can erase monitoring history to blind incident "
                    "response. Measurement names, tags and hostnames map out the internal "
                    "fleet, feeding lateral movement and target selection. Where the build is "
                    "outdated, the fingerprinted version enables exploitation of known InfluxDB "
                    "authentication-bypass and other CVEs."),
                remediation=(
                    "Turn on authentication — set `auth-enabled = true` under `[http]` in "
                    "`influxdb.conf` for 1.x (and create an admin plus least-privilege users "
                    "with `CREATE USER` / `GRANT`), or use token-based auth with scoped API "
                    "tokens in 2.x. Never expose 8086 anonymously: bind the service to an "
                    "internal `bind-address`, terminate TLS (`https-enabled = true` with a "
                    "certificate) so queries and tokens are encrypted, and firewall 8086 to "
                    "only collector/Grafana and admin hosts. Rotate any tokens that may have "
                    "been exposed, enable query logging, and alert on anonymous access and "
                    "destructive `DROP`/`DELETE` statements. Keep the server patched to a "
                    "supported release."),
                evidence=_grab(query, "results") or (_body(query)[:400]),
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://docs.influxdata.com/influxdb/v1/administration/authentication_and_authorization/",
                ],
            ))

        if not findings:
            self.log(f"{loc} influxdb: no unauthenticated access detected")
        return findings


# --------------------------------------------------------------------------- #
# Memcached (11211)
# --------------------------------------------------------------------------- #
class MemcachedModule(BaseModule):
    name = "memcached"
    ports = [11211]
    proto = "tcp"
    service_hints = ["memcached"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"

        # 1) Read-only detection over the service protocol (TCP).
        #    Prefer nmap memcached-info; fall back to a stdlib 'stats' query.
        out = ""
        if svc.proto != "udp" and self.have("nmap"):
            out = self.nmap(svc, scripts="memcached-info").out
        tcp_stats = ""
        stats_marker = bool(re.search(r"\bSTAT\b|\bversion\b|uptime|Process ID",
                                      out, re.I))
        if not stats_marker and svc.proto != "udp":
            tcp_stats = _tcp_stats(svc.ip, svc.port)
            stats_marker = bool(re.search(r"^STAT\s|\r\nSTAT\s|version",
                                          tcp_stats, re.I))

        # 2) UDP amplification probe (single read-only 'stats' datagram).
        udp_out, req_len, resp_len = _udp_stats(svc.ip, svc.port)
        udp_amp = bool(re.search(r"STAT\s|version", udp_out, re.I)) and resp_len > req_len
        amp_factor = round(resp_len / req_len, 1) if (udp_amp and req_len) else 0

        unauth = stats_marker or udp_amp
        if unauth:
            amp_line = ("The same instance also answered a source-spoofable UDP `stats` "
                        "request on "
                        f"11211/udp, returning ~{resp_len} bytes to a {req_len}-byte query "
                        f"(a ~{amp_factor}x amplification). Because UDP is connectionless the "
                        "source address can be forged, so this server can be used as a "
                        "reflector to flood a spoofed victim with traffic it never requested "
                        "— the same weakness behind the record-setting memcached DDoS "
                        "attacks (CVE-2018-1000115)."
                        if udp_amp else
                        "If UDP port 11211 is also reachable, the server can be abused as a "
                        "very high-factor UDP reflection/amplification source to launch "
                        "spoofed DDoS attacks against third parties (CVE-2018-1000115).")
            findings.append(self.finding(
                svc,
                title="Unauthenticated Memcached (Data + UDP Amplification)",
                description=(
                    "Memcached is a high-performance in-memory key/value cache that speaks a "
                    "simple line-based text protocol (and a binary protocol) with no "
                    "authentication in its default configuration — SASL is available but off "
                    "unless explicitly enabled, and older builds bind to all interfaces "
                    "(0.0.0.0) out of the box. This read-only `stats`/`version` request was "
                    "answered with server statistics, confirming that any host able to reach "
                    "the port can issue commands anonymously. With that access an attacker can "
                    "walk the keyspace (`stats items`, `stats cachedump`, `get <key>`) to read "
                    "whatever the application cached — commonly serialized session objects, "
                    "authentication tokens, rendered pages and query results — and can also "
                    "overwrite (`set`) or purge (`flush_all`) entries to poison the cache or "
                    "force a denial of service. The `stats` output further leaks version, "
                    "uptime, connection counts and memory footprint for fingerprinting. "
                    + amp_line),
                cwe=_CWE_306,
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm the port is open: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Enumerate over TCP: `nmap -p {svc.port} --script memcached-info "
                    f"{svc.ip}` (or `printf 'stats\\r\\n' | nc {svc.ip} {svc.port}`).",
                    "Observe `STAT`/`version` lines returned with no authentication "
                    "handshake, confirming anonymous command access. Use only read-only "
                    "commands (`stats`, `version`, `stats items`); never run `flush_all`, "
                    "`set`, or `delete`.",
                    f"Gauge how much data is cached read-only: `printf 'stats items\\r\\n' | "
                    f"nc {svc.ip} {svc.port}` shows slab item counts without dumping values on "
                    "a production cache.",
                    "Test UDP reflection (read-only): "
                    f"`nmap -sU -p {svc.port} --script memcached-info {svc.ip}` and observe a "
                    "response much larger than the request, which confirms the amplification "
                    "vector.",
                ],
                impact=(
                    "Anonymous read access lets an attacker dump the cache and recover "
                    "whatever the application stores there — session identifiers and auth "
                    "tokens that enable session hijacking and account takeover, cached PII, "
                    "and internal query results — often the fastest path to impersonating a "
                    "logged-in user. Write access allows cache poisoning (serving "
                    "attacker-controlled content or bypassing authorization checks that trust "
                    "cached values), and `flush_all` triggers a cache stampede against the "
                    "backing database, a denial-of-service condition. When the UDP listener is "
                    "exposed, the same host is weaponised against unrelated third parties: "
                    "attackers spoof a victim's source address and use the large "
                    "amplification factor to reflect a crushing traffic volume, the technique "
                    "that produced multi-hundred-gigabit and terabit DDoS attacks. Any "
                    "credentials or tokens recovered from cached objects frequently unlock the "
                    "upstream application and other systems through reuse."),
                remediation=(
                    "Put the cache behind authentication by enabling SASL (`-S`, with "
                    "memcached built `--enable-sasl`) and provisioning credentials per client, "
                    "and bind the daemon to an internal address with `-l <internal-ip>` (or "
                    "`127.0.0.1`) instead of 0.0.0.0. Disable the UDP listener entirely with "
                    "`-U 0` unless it is genuinely required — this removes the "
                    "reflection/amplification vector outright. Firewall TCP and UDP 11211 so "
                    "only the application tier can reach it, keep Memcached patched, and never "
                    "place a cache holding sessions or tokens on an untrusted network. Where "
                    "feasible, front access with a proxy that enforces TLS and access control, "
                    "and monitor for anonymous `stats cachedump` / `flush_all` activity."),
                evidence=(_grab(out, "STAT") or _grab(tcp_stats, "STAT")
                          or _grab(udp_out, "STAT") or (out[:400] or tcp_stats[:400])),
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://nmap.org/nsedoc/scripts/memcached-info.html",
                    "https://nvd.nist.gov/vuln/detail/CVE-2018-1000115",
                ],
            ))

        if not findings:
            self.log(f"{loc} memcached: no unauthenticated access detected")
        return findings


# --------------------------------------------------------------------------- #
# Apache Cassandra (9042 CQL / 9160 Thrift)
# --------------------------------------------------------------------------- #
class CassandraModule(BaseModule):
    name = "cassandra"
    ports = [9042, 9160]
    proto = "tcp"
    service_hints = ["cassandra"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; Cassandra checks skipped")
            return findings

        out = self.nmap(svc, scripts="cassandra-info").out
        # The cassandra-info NSE only returns cluster details when the node
        # answers without requiring authentication (default AllowAllAuthenticator).
        got_info = bool(re.search(r"cassandra-info", out, re.I)) and bool(
            re.search(r"Cluster name|Partitioner|Snitch|release version|Version",
                      out, re.I))

        if got_info:
            findings.append(self.finding(
                svc,
                title="Unauthenticated / Default Apache Cassandra Access",
                description=(
                    "Apache Cassandra serves client requests over the CQL binary protocol on "
                    "9042 and the legacy Thrift protocol on 9160. Its default `authenticator` "
                    "is `AllowAllAuthenticator`, which performs no authentication whatsoever — "
                    "any client that completes the protocol handshake is treated as an "
                    "authorized user. The `cassandra-info` probe retrieved cluster metadata "
                    "(cluster name, release version, partitioner, snitch) without supplying "
                    "credentials, which the NSE script only obtains when the node answers "
                    "anonymously, confirming `AllowAllAuthenticator` (or the equally weak "
                    "well-known default `cassandra`/`cassandra` superuser). With this access "
                    "an attacker can open a CQL session and run `DESCRIBE KEYSPACES` and "
                    "`SELECT` against every table to read the entire dataset, and — because "
                    "the paired `AllowAllAuthorizer` grants full rights — create, modify or "
                    "drop keyspaces and tables. The disclosed version and topology also map "
                    "the cluster for targeting known Cassandra CVEs, such as the CVE-2021-44521 "
                    "user-defined-function sandbox escape that yields remote code execution on "
                    "misconfigured nodes."),
                cwe=_CWE_306,
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Confirm the port is open: `nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Gather cluster info: `nmap -p {svc.port} --script cassandra-info "
                    f"{svc.ip}`.",
                    "Observe cluster name / release version / partitioner / snitch returned "
                    "without credentials, which confirms `AllowAllAuthenticator`.",
                    f"Confirm interactively (read-only): `cqlsh {svc.ip} {svc.port}` then "
                    "`DESCRIBE KEYSPACES;` (or log in with the default "
                    "`cassandra`/`cassandra`).",
                    "Size the exposure read-only with `DESCRIBE TABLES;` per keyspace to see "
                    "what data is stored. Do NOT run `INSERT`, `UPDATE`, `DROP`, or "
                    "`TRUNCATE` — schema enumeration is sufficient proof.",
                ],
                impact=(
                    "An unauthenticated (or default-credential) attacker can connect via CQL "
                    "and read every keyspace and table in the cluster, exfiltrating "
                    "application data and PII at scale across all replicas. The same "
                    "full-authorization access permits tampering with or dropping tables and "
                    "keyspaces, corrupting or destroying data the business depends on and "
                    "blinding downstream services. Cluster topology and version disclosure "
                    "aids lateral movement and lets an attacker target node-specific CVEs; on "
                    "nodes permitting user-defined functions the CVE-2021-44521 sandbox escape "
                    "can yield remote code execution as the Cassandra user and a foothold on "
                    "the host. Any credentials or tokens stored in tables commonly enable "
                    "onward compromise of the applications backed by the cluster."),
                remediation=(
                    "Replace the defaults in `cassandra.yaml`: set `authenticator: "
                    "PasswordAuthenticator` and `authorizer: CassandraAuthorizer`, then log in "
                    "as the built-in `cassandra` superuser, immediately change its password "
                    "(create a separate named superuser before demoting it), and define "
                    "least-privilege roles with `CREATE ROLE` / `GRANT`. Enable "
                    "client-to-node and node-to-node encryption (`client_encryption_options` "
                    "and `server_encryption_options` with `enabled: true`) so CQL traffic and "
                    "inter-node replication use TLS. Bind `rpc_address`/`listen_address` to a "
                    "management interface, disable the deprecated Thrift listener "
                    "(`start_rpc: false`) and unused UDFs "
                    "(`enable_user_defined_functions: false`), and firewall 9042/9160 to only "
                    "application and admin hosts. Keep the cluster patched and monitor for "
                    "anonymous logins and schema-change statements."),
                evidence=_grab(out, "cassandra-info") or _grab(out, "Cluster name"),
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://nmap.org/nsedoc/scripts/cassandra-info.html",
                    "https://nvd.nist.gov/vuln/detail/CVE-2021-44521",
                ],
            ))

        if not findings:
            self.log(f"{loc} cassandra: no unauthenticated/default access detected")
        return findings
