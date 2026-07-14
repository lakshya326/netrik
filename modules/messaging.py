"""Message brokers / queues: MQTT, AMQP (RabbitMQ), RabbitMQ management API,
Apache ZooKeeper, Apache Kafka, and Apache ActiveMQ.

All checks are strictly detection/validation-only and read-only:
  * MQTT      -> nmap mqtt-subscribe (anonymous SUBSCRIBE to '#', never PUBLISH).
  * AMQP      -> nmap amqp-info with the default guest/guest login.
  * RabbitMQ  -> HTTP GET /api/overview with guest:guest (management plugin).
  * ZooKeeper -> read-only four-letter-word admin commands (stat/srvr/envi).
  * Kafka     -> ApiVersions + Metadata protocol probe (no auth, no writes).
  * ActiveMQ  -> HTTP GET of the 8161 web console with admin:admin.

None of these send exploit payloads, publish messages, enqueue/produce data,
change configuration, or write to the target.
"""
from __future__ import annotations

import re
import socket
import struct
from typing import List

from modules.base import BaseModule

# Shared CVSS strings -------------------------------------------------------- #
# Unauthenticated full read of broker data (High).
_V_UNAUTH_READ = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"     # 7.5
# Default/weak credentials granting full broker control (High).
_V_DEFAULT_CREDS = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"   # 8.1

_REF_CWE306 = "https://cwe.mitre.org/data/definitions/306.html"
_REF_CWE1188 = "https://cwe.mitre.org/data/definitions/1188.html"


# --------------------------------------------------------------------------- #
# MQTT (1883 / 8883)
# --------------------------------------------------------------------------- #
class MQTTModule(BaseModule):
    name = "mqtt"
    ports = [1883, 8883]
    proto = "tcp"
    service_hints = ["mqtt"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; MQTT checks skipped")
            return findings

        # mqtt-subscribe connects with an empty CONNECT and SUBSCRIBEs to '#';
        # it never publishes. If the broker allows anonymous access it returns
        # topics and their most-recent retained payloads.
        out = self.nmap(svc, scripts="mqtt-subscribe",
                        script_args="mqtt-subscribe.listen-msgs=10,"
                                    "mqtt-subscribe.timeout=5s").out

        refused = re.search(r"not authori[sz]ed|connection refused|bad user|ERROR",
                            out, re.I)
        if re.search(r"mqtt-subscribe:", out) and not refused \
                and re.search(r"topic|payload|\$SYS|Topics", out, re.I):
            findings.append(self.finding(
                svc,
                title="Unauthenticated MQTT Broker (Anonymous Subscribe)",
                description=(
                    "MQTT (MQTT 3.1.1 / 5.0, OASIS) is a lightweight publish/subscribe "
                    "protocol in which every client connects to a central broker and "
                    "subscribes to topic filters; authentication is optional and enforced "
                    "entirely by the broker. This broker accepted a CONNECT whose "
                    "username/password fields were empty (or ignored) and then honoured a "
                    "SUBSCRIBE to the multi-level wildcard '#', which matches every topic "
                    "in the namespace. Mosquitto's `allow_anonymous` historically defaulted "
                    "to permitting anonymous clients, and many deployments disable auth for "
                    "convenience, so a broker that never sets it becomes a network-wide read "
                    "tap. Because the broker streams live traffic and replays the last "
                    "retained message on each topic, one wildcard subscription discloses "
                    "sensor telemetry, device and application state, actuator command "
                    "topics, and any credentials, tokens, or PII that producers publish. "
                    "The $SYS/# tree, exposing broker version, client counts, and "
                    "subscription metadata, was also readable, confirming no ACL restricts "
                    "anonymous clients and giving an attacker a passive, real-time feed of "
                    "the entire messaging fabric without a single credential."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=7.5,
                cvss_vector=_V_UNAUTH_READ,
                steps=[
                    f"Confirm the target port is an open MQTT listener: "
                    f"`nmap -p {svc.port} -sV {svc.ip}` and note a `mqtt` service banner "
                    "(typically Mosquitto or EMQX).",
                    f"Run the read-only anonymous subscribe probe: "
                    f"`nmap -p {svc.port} --script mqtt-subscribe {svc.ip}`, which sends a "
                    "credential-less CONNECT and a SUBSCRIBE to `#` and never publishes.",
                    "Observe live topic names and their retained payloads returned with no "
                    "`Not authorized`/`Connection Refused` CONNACK, confirming anonymous "
                    "read access is granted.",
                    f"Verify manually with a subscribe-only client: "
                    f"`mosquitto_sub -h {svc.ip} -p {svc.port} -t '#' -v -C 5` and watch "
                    "messages arrive without supplying `-u`/`-P` credentials. Do NOT publish.",
                    f"Gauge blast radius by reading broker internals only: "
                    f"`mosquitto_sub -h {svc.ip} -p {svc.port} -t '$SYS/#' -v -C 20` to list "
                    "client counts and broker version without altering any topic.",
                    "Review the captured topic hierarchy for sensitive names (e.g. "
                    "`*/token`, `*/config`, command/control topics) to scope exposed systems "
                    "and data, without sending any PUBLISH.",
                ],
                impact=(
                    "An unauthenticated attacker on the same network gains a continuous, "
                    "silent feed of every message the broker carries — IoT/OT sensor "
                    "readings, device state, application events, and any API keys, session "
                    "tokens, or personal data published in the clear. Because MQTT topics "
                    "often double as a command channel, the same misconfiguration that "
                    "permits anonymous subscribe almost always permits anonymous PUBLISH, "
                    "letting an attacker forge control messages to actuators, gateways, or "
                    "backend consumers and drive physical or business logic from outside. "
                    "Credentials and internal hostnames harvested from payloads frequently "
                    "unlock adjacent systems, turning one exposed broker into a pivot into "
                    "the wider environment. In OT/ICS contexts this escalates from data "
                    "disclosure to safety impact, since spoofed commands may reach "
                    "programmable devices that act on the physical world."),
                remediation=(
                    "Set `allow_anonymous false` in `mosquitto.conf` (or the equivalent on "
                    "EMQX/HiveMQ/VerneMQ) so the broker rejects every credential-less "
                    "CONNECT, and provision per-client credentials via a `password_file` or, "
                    "preferably, X.509 client-certificate authentication. Enforce a per-client "
                    "ACL file (`acl_file`) granting each producer/consumer read or write only "
                    "on the topic prefixes it needs, and explicitly deny `#` and `$SYS/#` to "
                    "application clients. Terminate traffic over TLS on 8883 (`listener 8883` "
                    "with `cafile`/`certfile`/`keyfile`) and disable or firewall the plaintext "
                    "1883 listener. Finally, restrict the broker at the network layer to known "
                    "producer/consumer hosts and monitor CONNECT/SUBSCRIBE logs for anonymous "
                    "or wildcard subscriptions as a detection control."),
                evidence=self.grab(out, "mqtt-subscribe", 700),
                references=[
                    _REF_CWE306,
                    "https://nmap.org/nsedoc/scripts/mqtt-subscribe.html",
                ],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} mqtt: no anonymous subscribe (or auth required)")
        return findings


# --------------------------------------------------------------------------- #
# AMQP / RabbitMQ broker (5672 / 5671)
# --------------------------------------------------------------------------- #
class AMQPModule(BaseModule):
    name = "amqp"
    ports = [5672, 5671]
    proto = "tcp"
    service_hints = ["amqp", "rabbitmq"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; AMQP checks skipped")
            return findings

        # amqp-info performs the AMQP handshake and logs in with the default
        # guest/guest credentials (its defaults). A completed handshake that
        # returns server properties means the default/anonymous login was
        # accepted; a refused login yields an ACCESS_REFUSED error instead.
        out = self.nmap(svc, scripts="amqp-info").out

        refused = re.search(r"ACCESS_REFUSED|login was refused|not allowed|ERROR",
                            out, re.I)
        got_props = re.search(r"amqp-info:", out) and re.search(
            r"product:|version:|mechanisms:|RabbitMQ", out, re.I)
        if got_props and not refused:
            findings.append(self.finding(
                svc,
                title="RabbitMQ/AMQP Default or Anonymous Access",
                description=(
                    "This broker speaks AMQP 0-9-1 and completed the connection handshake "
                    "— Connection.Start / Start-Ok / Tune / Open — authenticating with the "
                    "well-known default `guest`/`guest` credentials via the PLAIN SASL "
                    "mechanism, then returned its server properties (product, version, "
                    "capabilities). RabbitMQ ships the built-in `guest` user with a known "
                    "password and, since 3.3, confines it to loopback via `loopback_users`; "
                    "that a remote handshake succeeded means the loopback guard was removed, "
                    "the password was never changed, or a permissive/anonymous auth backend "
                    "is in use. AMQP authentication is enforced by the broker at connection "
                    "time, so once the default login is accepted a client holds a full "
                    "session on the default vhost '/' and can declare and bind exchanges, "
                    "declare and consume from queues, and publish messages. Default-credential "
                    "exposure is high-impact on a broker because it sits in the data path of "
                    "the applications it serves, and `guest` typically carries "
                    "administrator-equivalent configure/write/read permissions on the vhost. "
                    "An attacker needs nothing but network reachability and two five-character "
                    "strings to reach the business data flowing through the queues."),
                cwe="CWE-1188: Initialization of a Resource with an Insecure Default",
                cvss_score=8.1,
                cvss_vector=_V_DEFAULT_CREDS,
                steps=[
                    f"Confirm the port is an AMQP broker: `nmap -p {svc.port} -sV {svc.ip}` "
                    "and note a banner such as `amqp`/`RabbitMQ`.",
                    f"Run the read-only handshake probe with default credentials: "
                    f"`nmap -p {svc.port} --script amqp-info {svc.ip}`.",
                    "Observe the script print `product: RabbitMQ`, a version, and SASL "
                    "`mechanisms`, with no `ACCESS_REFUSED`/`login was refused`, confirming "
                    "the `guest`/`guest` (or anonymous) login was accepted.",
                    f"Verify manually by opening (but not using) a session: "
                    f"`python3 -c \"import pika; pika.BlockingConnection("
                    f"pika.ConnectionParameters('{svc.ip}', {svc.port}, "
                    "credentials=pika.PlainCredentials('guest','guest')))\"` returns without "
                    "raising `ProbableAuthenticationError`.",
                    "Gauge blast radius without writing: an accepted default login on the "
                    "'/' vhost implies the `guest` account's configured permissions "
                    "(typically configure/write/read on `.*`); confirm the granted scope "
                    "out-of-band via the management API on port 15672 rather than declaring, "
                    "consuming, or purging anything here.",
                ],
                impact=(
                    "Because RabbitMQ sits directly in the message path of the applications "
                    "it serves, a valid `guest` session on the default vhost lets an attacker "
                    "consume queued messages — reading orders, events, PII, or inter-service "
                    "credentials in transit — and publish forged messages that downstream "
                    "consumers process as trusted work. The default `guest` account "
                    "customarily holds full configure/write/read permissions, so the attacker "
                    "can also declare and delete exchanges and queues, rebind routing, and "
                    "unacknowledge or purge messages, causing message loss and denial of "
                    "service across every application on the broker. Secrets and internal "
                    "hostnames recovered from message bodies routinely enable lateral movement "
                    "to databases, APIs, and other brokers. If the management plugin is "
                    "enabled on 15672 the same default credentials typically unlock a web "
                    "administrator session, escalating this from data-plane access to full "
                    "broker administration."),
                remediation=(
                    "Delete the built-in `guest` user (`rabbitmqctl delete_user guest`) or, "
                    "at minimum, confine it to loopback by ensuring the shipped default "
                    "`loopback_users = [guest]` in `rabbitmq.conf` is not overridden to an "
                    "empty list. Provision one account per application with "
                    "`rabbitmqctl add_user` and a strong unique password, then grant "
                    "least-privilege permissions per vhost with "
                    "`rabbitmqctl set_permissions -p <vhost> <user> <configure> <write> "
                    "<read>` using narrow regexes rather than `.*`. Require TLS on the 5671 "
                    "listener (`ssl_options` with CA, cert, and key, and "
                    "`ssl_options.verify = verify_peer` for client-cert auth) and disable or "
                    "firewall the plaintext 5672 listener. Restrict AMQP at the network layer "
                    "to known producer/consumer hosts and enable connection and "
                    "authentication-failure logging so brute-force and default-login attempts "
                    "are alerted on."),
                evidence=self.grab(out, "amqp-info", 700),
                references=[
                    _REF_CWE1188,
                    _REF_CWE306,
                    "https://nmap.org/nsedoc/scripts/amqp-info.html",
                    "https://www.rabbitmq.com/access-control.html",
                ],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} amqp: no default/anonymous login accepted")
        return findings


# --------------------------------------------------------------------------- #
# RabbitMQ management HTTP API (15672)
# --------------------------------------------------------------------------- #
class RabbitMgmtModule(BaseModule):
    name = "rabbitmq_mgmt"
    ports = [15672]
    proto = "tcp"
    service_hints = ["rabbitmq"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("curl"):
            self.note(svc, "curl not installed; RabbitMQ management check skipped")
            return findings

        base = f"http://{svc.ip}:{svc.port}"
        # Read-only GET of the overview endpoint with default guest:guest.
        r = self.sh(["curl", "-s", "--max-time", "15", "-u", "guest:guest",
                     "-w", "\nHTTP_STATUS:%{http_code}\n", f"{base}/api/overview"],
                    timeout=40)
        out = r.out

        if "HTTP_STATUS:200" in out and re.search(
                r"management_version|rabbitmq_version|product_version|cluster_name|"
                r'"product_name"\s*:\s*"RabbitMQ"', out, re.I):
            findings.append(self.finding(
                svc,
                title="RabbitMQ Management Default Credentials",
                description=(
                    "The RabbitMQ management plugin (`rabbitmq_management`) exposes an HTTP "
                    "REST API and web UI on this port, and it accepted HTTP Basic "
                    "authentication with the default `guest`/`guest` credentials. The "
                    "authenticated `GET /api/overview` returned cluster name, RabbitMQ and "
                    "Erlang versions, and node statistics — an endpoint served only to a "
                    "logged-in user — confirming a live administrative session rather than a "
                    "mere banner. The management API is a superset of the AMQP data plane: "
                    "over HTTP it exposes every vhost, user, permission, policy, exchange, "
                    "and queue, and via `GET /api/queues/<vhost>/<name>/get` can even "
                    "retrieve message bodies. The built-in `guest` account carries the "
                    "`administrator` tag, so a successful login is equivalent to full control "
                    "of the broker and everything routed through it. Reaching this state "
                    "requires only HTTP access to the port and the two default strings baked "
                    "into every stock RabbitMQ install."),
                cwe="CWE-1188: Initialization of a Resource with an Insecure Default",
                cvss_score=8.1,
                cvss_vector=_V_DEFAULT_CREDS,
                steps=[
                    f"Confirm the port is open and serving the management HTTP interface: "
                    f"`nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Authenticate to the REST API with the default credentials: "
                    f"`curl -s -u guest:guest {base}/api/overview` and observe an HTTP 200 "
                    "whose JSON contains `rabbitmq_version` and `cluster_name`.",
                    f"Browse to `{base}/` and log in with guest / guest to reach the "
                    "management web console.",
                    f"Confirm administrative scope read-only: "
                    f"`curl -s -u guest:guest {base}/api/users` and "
                    f"`curl -s -u guest:guest {base}/api/vhosts` return the full user and "
                    "vhost lists that only an `administrator`-tagged session can read.",
                    "Note that the `guest` account's `administrator` tag means these reads "
                    "confirm full control; do not create, delete, or modify users, vhosts, "
                    "or messages as proof.",
                ],
                impact=(
                    "A default `guest` login on the management plugin grants "
                    "administrator-equivalent control of the entire broker over a simple "
                    "HTTP API. An attacker can read message contents directly "
                    "(`/api/queues/<vhost>/<name>/get`), exposing orders, events, PII, or "
                    "inter-service credentials carried by the applications; create, tag, and "
                    "grant permissions to new users for durable backdoor access; and rewrite "
                    "policies, exchanges, bindings, and queues to intercept, reroute, or drop "
                    "traffic. Deleting vhosts or queues, or purging messages, causes immediate "
                    "denial of service across every service that depends on the broker. "
                    "Credentials and internal service names harvested from message bodies and "
                    "the topology commonly enable onward lateral movement, and because the "
                    "interface is plain HTTP the compromise needs no specialised tooling — a "
                    "browser or `curl` is sufficient."),
                remediation=(
                    "Delete the `guest` user (`rabbitmqctl delete_user guest`) or ensure it "
                    "stays confined to loopback via the default `loopback_users = [guest]`; "
                    "the loopback guard applies to the management UI too, so a remote login "
                    "proves it was weakened. Create named administrator accounts with strong "
                    "unique passwords and the minimum tags required, and give applications "
                    "separate non-admin users scoped per vhost. Serve the management interface "
                    "over HTTPS by configuring `management.ssl.*` (port 15671) and disable the "
                    "plaintext 15672 listener, or bind the plugin to a dedicated management "
                    "interface only. Firewall the management port to the administrator subnet "
                    "and enable access/auth logging so default-credential and brute-force "
                    "attempts against `/api` are detected."),
                evidence=out[:700],
                references=[
                    _REF_CWE1188,
                    "https://www.rabbitmq.com/management.html",
                    "https://www.rabbitmq.com/access-control.html",
                ],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} rabbitmq_mgmt: default guest login not accepted")
        return findings


# --------------------------------------------------------------------------- #
# Apache ZooKeeper (2181)
# --------------------------------------------------------------------------- #
class ZookeeperModule(BaseModule):
    name = "zookeeper"
    ports = [2181]
    proto = "tcp"
    service_hints = ["zookeeper"]

    # Read-only "four-letter word" admin commands.
    _FLW = ("stat", "srvr", "envi")
    _ZK_MARKERS = re.compile(
        r"Zookeeper version|zk_version|Mode:\s|Clients:|Latency min/avg/max|"
        r"Node count|Received:\s|server\.\d+=|zookeeper\.", re.I)

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []

        best = ""
        used = ""
        for word in self._FLW:
            out = self._zk_flw(svc.ip, svc.port, word)
            if out and self._ZK_MARKERS.search(out):
                best, used = out, word
                break

        if best:
            findings.append(self.finding(
                svc,
                title="Unauthenticated Apache ZooKeeper",
                description=(
                    "Apache ZooKeeper is a centralized coordination service whose control "
                    "port answers a set of diagnostic 'four-letter words' (4lw) over a raw "
                    "TCP connection, with no authentication step in the protocol itself. "
                    f"This instance replied to the read-only 4lw command '{used}' from an "
                    "anonymous client, disclosing its version, ensemble mode "
                    "(standalone/leader/follower), connected client addresses, live "
                    "configuration, and JVM/environment details. ZooKeeper performs no "
                    "client authentication by default — access control is optional and "
                    "applied per-znode via ACLs that overwhelmingly default to "
                    "'world:anyone:cdrwa' — so any host able to reach the port is a fully "
                    "privileged client. The znode tree it coordinates is not incidental "
                    "data: it routinely holds service-discovery registrations, broker and "
                    "database endpoints, feature flags, and application secrets for the "
                    "Kafka, HBase, Solr, or NiFi clusters built on top of it. Exposure of "
                    "the 4lw surface both leaks the internal topology directly and signals "
                    "that the far more sensitive znode data is reachable by the same "
                    "unauthenticated path."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=7.5,
                cvss_vector=_V_UNAUTH_READ,
                steps=[
                    f"Confirm the port is an open ZooKeeper listener: "
                    f"`nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Send the read-only diagnostic command over a raw socket: "
                    f"`echo {used} | nc {svc.ip} {svc.port}` (any of `stat`, `srvr`, `envi`, "
                    "`conf`).",
                    "Observe server version, mode, client list, and configuration returned "
                    "with no authentication prompt or error, confirming the 4lw surface is "
                    "exposed to anonymous clients.",
                    f"Confirm znode read access with the shipped client: "
                    f"`zkCli.sh -server {svc.ip}:{svc.port}`, then `ls /` to list top-level "
                    "znodes and `get <znode>` to read a value, without providing credentials.",
                    f"Gauge blast radius read-only: `echo mntr | nc {svc.ip} {svc.port}` for "
                    f"detailed metrics, and walk `ls -R /` in `zkCli` to map "
                    "service-discovery and config paths; read only — do not `create`, `set`, "
                    "or `delete` any znode.",
                    "Review recovered znode paths (e.g. `/brokers`, `/config`, `/services`, "
                    "credential nodes) to scope which dependent clusters and secrets are "
                    "exposed.",
                ],
                impact=(
                    "An unauthenticated attacker can read the entire znode tree — "
                    "service-discovery registrations, broker/database endpoints, cluster "
                    "configuration, and any credentials or tokens stored there — giving both "
                    "a precise map of the internal environment and often the keys to it. "
                    "Because the default `world:anyone:cdrwa` ACL grants write and delete as "
                    "well as read, the same access typically permits tampering with "
                    "coordination data: rewriting a broker's registered address, deleting "
                    "controller/leader znodes, or corrupting configuration, which can "
                    "misdirect clients or bring down the dependent Kafka, HBase, Solr, or "
                    "NiFi cluster (denial of service). Endpoints and secrets recovered here "
                    "frequently unlock those downstream systems directly, turning a "
                    "coordination-service exposure into compromise of the data platform it "
                    "underpins. The 4lw metrics also help an attacker fingerprint the version "
                    "to select CVEs and identify quorum members for a broader attack on the "
                    "ensemble."),
                remediation=(
                    "Restrict the diagnostic surface with `4lw.commands.whitelist` set to "
                    "only the commands monitoring needs (e.g. `srvr,ruok`) rather than `*`, "
                    "and expose metrics via the dedicated AdminServer bound to localhost "
                    "instead. Enable client authentication with SASL (Kerberos or Digest via "
                    "`authProvider.sasl`) and replace permissive znode ACLs with "
                    "least-privilege `sasl:`/`digest:` schemes, removing `world:anyone` "
                    "write/delete rights; enforce authentication for new connections with "
                    "`enforce.auth.enabled`/`enforce.auth.schemes`. Encrypt client and quorum "
                    "traffic with TLS via the Netty transport (`secureClientPort`, "
                    "`ssl.keyStore.*`, `ssl.trustStore.*`). Finally, firewall ports 2181 and "
                    "the 2888/3888 quorum ports to the cluster and its authorized clients "
                    "only, and alert on 4lw access from unexpected sources."),
                evidence=best[:600].strip(),
                references=[
                    _REF_CWE306,
                    "https://zookeeper.apache.org/doc/current/zookeeperAdmin.html",
                ],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} zookeeper: no unauthenticated 4lw response")
        return findings

    def _zk_flw(self, ip: str, port: int, word: str, timeout: int = 6) -> str:
        """Send one read-only four-letter word and return the response text."""
        if self.ctx.runner.dry_run:
            return ""
        try:
            with socket.create_connection((ip, port), timeout=timeout) as s:
                s.settimeout(timeout)
                s.sendall(word.encode("ascii"))
                chunks: List[bytes] = []
                total = 0
                while True:
                    try:
                        data = s.recv(4096)
                    except socket.timeout:
                        break
                    if not data:
                        break
                    chunks.append(data)
                    total += len(data)
                    if total > 65536:
                        break
                return b"".join(chunks).decode("utf-8", "replace")
        except OSError:
            return ""


# --------------------------------------------------------------------------- #
# Apache Kafka (9092)
# --------------------------------------------------------------------------- #
class KafkaModule(BaseModule):
    name = "kafka"
    ports = [9092]
    proto = "tcp"
    service_hints = ["kafka"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []

        is_kafka, brokers = self._kafka_probe(svc.ip, svc.port)
        if is_kafka and brokers:
            evidence = "Cluster metadata returned without authentication.\n" \
                       "Advertised brokers: " + ", ".join(brokers[:10])
            findings.append(self.finding(
                svc,
                title="Unauthenticated Apache Kafka Broker",
                description=(
                    "Apache Kafka speaks a custom length-prefixed binary protocol over TCP; "
                    "a client issues `ApiVersions` and then `Metadata` to learn the cluster "
                    "layout before producing or consuming. This broker answered an anonymous "
                    "`Metadata` request and returned its advertised listener endpoints "
                    "without first demanding a SASL authentication exchange, meaning the "
                    "listener is configured with the `PLAINTEXT` security protocol (not "
                    "`SASL_PLAINTEXT`/`SASL_SSL`) or with no authorizer enforcing identity. "
                    "Kafka authenticates per listener and authorizes via an optional "
                    "`authorizer.class.name`; when neither is set the broker treats every "
                    "connection as the `ANONYMOUS` principal, which — absent ACLs — is "
                    "allowed to describe the cluster, list and read topics, and produce "
                    "records. The `Metadata` response also leaks the brokers' advertised "
                    "hostnames and ports, exposing internal topology and additional listeners "
                    "to pivot toward. Network reachability alone is therefore sufficient to "
                    "read and generally write the entire event stream flowing through the "
                    "cluster."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=7.5,
                cvss_vector=_V_UNAUTH_READ,
                steps=[
                    f"Confirm the port is an open Kafka listener: "
                    f"`nmap -p {svc.port} -sV {svc.ip}`.",
                    f"Request cluster metadata with no credentials: "
                    f"`kcat -b {svc.ip}:{svc.port} -L` (or "
                    f"`kafka-topics.sh --bootstrap-server {svc.ip}:{svc.port} --list`).",
                    "Observe the broker and topic listing returned with no SASL handshake or "
                    "`SaslAuthenticationException`, confirming the listener accepts the "
                    "`ANONYMOUS` principal.",
                    f"Confirm read access without consuming application data by reading a "
                    f"single record from a low-risk topic: "
                    f"`kcat -b {svc.ip}:{svc.port} -C -t <topic> -o -1 -c 1`.",
                    f"Gauge blast radius read-only: enumerate consumer groups with "
                    f"`kafka-consumer-groups.sh --bootstrap-server {svc.ip}:{svc.port} "
                    f"--list` and inspect topic configs; do not produce, delete, or alter "
                    "any topic.",
                    "Review the advertised broker hostnames from the metadata and the topic "
                    "names to scope which internal systems and data categories are exposed, "
                    "and to identify additional listeners for pivoting.",
                ],
                impact=(
                    "With no authentication or ACLs, an attacker on the network becomes an "
                    "authorized `ANONYMOUS` client and can enumerate every topic and consume "
                    "its full history and live stream — Kafka is commonly the backbone for "
                    "order events, clickstreams, CDC feeds from production databases, and "
                    "audit logs, so this typically exposes large volumes of application and "
                    "customer data at once. The same unrestricted access almost always "
                    "permits producing records, letting an attacker inject forged events that "
                    "downstream microservices, stream processors, and data warehouses ingest "
                    "as trusted input — corrupting analytics, triggering business logic, or "
                    "poisoning ML pipelines. Administrative protocol requests can further "
                    "create or delete topics and alter configurations, causing durable data "
                    "loss and denial of service across every consumer. Secrets and internal "
                    "endpoints observed in message payloads and the advertised broker list "
                    "frequently seed lateral movement into the databases and services wired "
                    "to the bus."),
                remediation=(
                    "Configure every listener with an authenticating security protocol — "
                    "`SASL_SSL` with SASL/SCRAM-SHA-512 or SASL/GSSAPI (Kerberos), or mutual "
                    "TLS (`ssl.client.auth=required`) — and remove any "
                    "`PLAINTEXT`/`SASL_PLAINTEXT` listener from "
                    "`listeners`/`advertised.listeners`. Enable the authorizer "
                    "(`authorizer.class.name`, e.g. the KRaft `StandardAuthorizer` or the "
                    "ZooKeeper-based `AclAuthorizer`) and set "
                    "`allow.everyone.if.no.acl.found=false`, then grant least-privilege "
                    "topic/group ACLs per principal with `kafka-acls.sh`. Encrypt both client "
                    "and inter-broker traffic with TLS and set "
                    "`security.inter.broker.protocol` accordingly. Finally, firewall port "
                    "9092 (and any other broker listeners) to known producer/consumer hosts "
                    "and monitor for anonymous connections and authorization denials."),
                evidence=evidence,
                references=[
                    _REF_CWE306,
                    "https://kafka.apache.org/documentation/#security",
                ],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} kafka: no unauthenticated metadata "
                     "(auth required or not a Kafka broker)")
        return findings

    def _kafka_probe(self, ip: str, port: int, timeout: int = 8):
        """Confirm Kafka via ApiVersions, then read cluster metadata (read-only).

        Returns (is_kafka, [broker "host:port", ...]).
        """
        if self.ctx.runner.dry_run:
            return (False, [])
        try:
            with socket.create_connection((ip, port), timeout=timeout) as s:
                s.settimeout(timeout)
                # ApiVersions v0 (api_key=18) — allowed pre-auth; confirms Kafka.
                s.sendall(_kafka_request(18, 0, 1, b""))
                av = _read_kafka_frame(s)
                if not av or len(av) < 6:
                    return (False, [])
                corr = struct.unpack_from(">i", av, 0)[0]
                if corr != 1:
                    return (False, [])
                # Metadata v1 (api_key=3), null topics array (-1) => all topics.
                s.sendall(_kafka_request(3, 1, 2, struct.pack(">i", -1)))
                md = _read_kafka_frame(s)
                brokers = _parse_kafka_brokers(md) if md else []
                return (True, brokers)
        except OSError:
            return (False, [])


# --------------------------------------------------------------------------- #
# Apache ActiveMQ (61616 OpenWire / 8161 web console)
# --------------------------------------------------------------------------- #
class ActiveMQModule(BaseModule):
    name = "activemq"
    ports = [61616, 8161]
    proto = "tcp"
    service_hints = ["activemq"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []

        # The default-credential check applies to the 8161 web console only;
        # 61616 is the binary OpenWire transport with no web console.
        if svc.port != 8161:
            self.log(f"{svc.ip}:{svc.port} activemq: OpenWire transport, "
                     "no web-console credential check")
            return findings

        if not self.have("curl"):
            self.note(svc, "curl not installed; ActiveMQ console check skipped")
            return findings

        base = f"http://{svc.ip}:{svc.port}"
        # Read-only GET of the admin console with the default admin:admin login.
        r = self.sh(["curl", "-s", "-L", "--max-time", "15", "-u", "admin:admin",
                     "-w", "\nHTTP_STATUS:%{http_code}\n", f"{base}/admin/"], timeout=40)
        out = r.out

        if "HTTP_STATUS:200" in out and re.search(r"ActiveMQ", out, re.I):
            findings.append(self.finding(
                svc,
                title="Apache ActiveMQ Web Console Default Credentials",
                description=(
                    "Apache ActiveMQ ships a Jetty-hosted administrative web console on port "
                    "8161 whose HTTP Basic realm is defined in "
                    "`conf/jetty-realm.properties`, and that file is seeded out of the box "
                    "with an `admin`/`admin` account (and a `user`/`user` account). This "
                    "console accepted those default credentials and returned the "
                    "authenticated `/admin/` page (HTTP 200), confirming a live administrator "
                    "session rather than the login challenge an unconfigured deployment would "
                    "present. The console is a full management surface: it lists and "
                    "manipulates queues and topics, shows active connections and "
                    "subscriptions, and can browse, move, copy, and purge the messages held "
                    "in every destination. Because it is a stock, unchanged credential on a "
                    "well-known default port, it is trivially discoverable and requires no "
                    "exploit — just an HTTP request. Console access has also historically "
                    "been the entry point that turns ActiveMQ CVEs into remote code "
                    "execution, so it carries risk well beyond message management."),
                cwe="CWE-1188: Initialization of a Resource with an Insecure Default",
                cvss_score=8.1,
                cvss_vector=_V_DEFAULT_CREDS,
                steps=[
                    f"Confirm the console port is serving HTTP: "
                    f"`nmap -p {svc.port} -sV {svc.ip}` (Jetty / ActiveMQ admin).",
                    f"Authenticate with the default credentials: "
                    f"`curl -s -u admin:admin {base}/admin/` and observe an HTTP 200 whose "
                    "body contains `ActiveMQ` console markup rather than a 401 challenge.",
                    f"Browse to `{base}/admin/` in a browser and log in with admin / admin "
                    "to reach the management UI.",
                    f"Confirm administrative scope read-only via the queue listing: "
                    f"`curl -s -u admin:admin {base}/admin/queues.jsp` returns the "
                    "destination table with message counts.",
                    "Enumerate destinations, consumers, and connection details from the "
                    "console to gauge which applications and data flow through the broker; "
                    "do not send, move, delete, or purge any message as proof.",
                ],
                impact=(
                    "A default admin login yields full administrative control of the broker: "
                    "the attacker can browse and read the contents of every queue and topic "
                    "— exposing orders, events, PII, or inter-service credentials in transit "
                    "— and can create, delete, or purge destinations to cause message loss "
                    "and denial of service across dependent applications. Forging or "
                    "replaying messages through the console lets the attacker feed downstream "
                    "consumers trusted-looking work, subverting business logic. The console "
                    "and its co-located management endpoints (Jolokia/REST) have repeatedly "
                    "been the pivot for ActiveMQ remote-code-execution chains (for example "
                    "the CVE-2016-3088 fileserver upload and Jolokia-based attacks), so "
                    "console compromise frequently escalates to full host takeover and a "
                    "foothold for lateral movement. Credentials and hostnames observed in "
                    "messages and configuration commonly unlock adjacent systems as well."),
                remediation=(
                    "Replace the default `admin` and `user` passwords in "
                    "`conf/jetty-realm.properties` with strong unique values (and remove any "
                    "account you do not need), or disable the console entirely by removing "
                    "the web-console import from `conf/jetty.xml` if it is not required. Bind "
                    "the Jetty connector to `127.0.0.1` or a dedicated management interface in "
                    "`conf/jetty.xml` rather than `0.0.0.0`, and serve it over TLS (or front "
                    "it with an authenticating reverse proxy). Lock down the co-located "
                    "Jolokia/REST endpoints under the same authentication and restrict their "
                    "allowed origins, and keep ActiveMQ patched to close known "
                    "console-reachable RCEs. Finally, firewall port 8161 to the administrator "
                    "subnet only and enable access logging to detect default-credential and "
                    "brute-force attempts."),
                evidence=out[:700],
                references=[
                    _REF_CWE1188,
                    "https://activemq.apache.org/web-console",
                ],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} activemq: default admin login not accepted")
        return findings


# --------------------------------------------------------------------------- #
# Kafka wire-protocol helpers (read-only; pure stdlib)
# --------------------------------------------------------------------------- #
def _kafka_request(api_key: int, api_version: int, corr_id: int, body: bytes,
                   client_id: bytes = b"np") -> bytes:
    """Frame a Kafka request: length-prefixed [header + body]."""
    header = struct.pack(">hhi", api_key, api_version, corr_id)
    header += struct.pack(">h", len(client_id)) + client_id
    msg = header + body
    return struct.pack(">i", len(msg)) + msg


def _recv_exact(sock, n: int) -> bytes:
    """Read exactly n bytes (or return what was received before EOF)."""
    buf = b""
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
    return buf


def _read_kafka_frame(sock):
    """Read one length-prefixed Kafka response; return the payload or None."""
    size_bytes = _recv_exact(sock, 4)
    if len(size_bytes) < 4:
        return None
    (size,) = struct.unpack(">i", size_bytes)
    if size <= 0 or size > 10_000_000:
        return None
    payload = _recv_exact(sock, size)
    return payload if len(payload) == size else None


def _parse_kafka_brokers(data: bytes) -> List[str]:
    """Parse the broker list out of a Metadata v1 response (best effort)."""
    brokers: List[str] = []
    try:
        off = 4  # skip correlation_id (response header v0)
        (count,) = struct.unpack_from(">i", data, off)
        off += 4
        if count < 0 or count > 10000:
            return []
        for _ in range(count):
            off += 4  # node_id (int32)
            (hlen,) = struct.unpack_from(">h", data, off)
            off += 2
            if hlen < 0:
                host = ""
            else:
                host = data[off:off + hlen].decode("utf-8", "replace")
                off += hlen
            (port,) = struct.unpack_from(">i", data, off)
            off += 4
            (rlen,) = struct.unpack_from(">h", data, off)  # rack (nullable, v1)
            off += 2
            if rlen > 0:
                off += rlen
            if host:
                brokers.append(f"{host}:{port}")
    except (struct.error, IndexError, UnicodeDecodeError):
        pass
    return brokers
