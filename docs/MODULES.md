# Netrik Module Reference

> *See Beyond the Network.*

This page documents **what Netrik checks**, organized by service category. Netrik parses your
Nmap results file (`.gnmap` / `.nmap` / `.xml`), maps every open `ip:port` service to the module(s)
that handle it, and runs those modules against the hosts exposing each service.

**Everything on this page is detection and validation only.** Netrik uses safe Nmap NSE scripts and
read-only protocol queries to confirm whether a weakness is *present and reachable*. It never sends
exploit payloads, never performs destructive actions (no DoS, no writes/deletes, no config changes,
no print jobs, no ICS writes), and treats all network-scope checks as passive. Findings that
reference a CVE or a term like "RCE" or "backdoor" describe an **exposure that was detected** — a
vulnerable version, an unauthenticated interface, or a misconfiguration — not an attack that was
carried out. Credential testing is opt-in (`--creds`) and uses tiny wordlists at low concurrency.

## How to read the tables

- **Service** — the module's short name (as shown by `./run.sh --list-modules`).
- **Port(s)** — the default ports the module is bound to, with transport (`/tcp` or `/udp`). Netrik
  still routes a service to the right module by name/product when it runs on a non-default port.
- **Module file** — the file under `modules/` that implements the check. Adding a module is just
  dropping a new `modules/<name>.py` file; the registry auto-discovers it.
- **What it checks** — a short, detection-only summary of the conditions the module validates.

Netrik ships **65 auto-discovered module classes across 35 files** covering 50+ ports. The tables
below are grouped for readability; the authoritative, always-current list is
`./run.sh --list-modules`.

---

## Remote access & administration

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| ftp | 21, 990 /tcp | `modules/ftp.py` | Anonymous login, cleartext credential/data transport, FTP bounce support, known-vulnerable versions (e.g. vsftpd 2.3.4, CVE-2011-2523), opt-in weak/default credentials |
| ssh | 22, 2222 /tcp | `modules/ssh.py` | SSH protocol v1 support, weak/legacy ciphers, MACs and key-exchange algorithms, password authentication exposure, opt-in weak/default credentials |
| telnet | 23, 2323 /tcp | `modules/telnet.py` | Cleartext remote administration exposure, NTLM host/domain information disclosure, opt-in weak/default credentials |
| rdp | 3389 /tcp | `modules/rdp.py` | Network Level Authentication (NLA) not enforced, MS12-020 and BlueKeep (CVE-2019-0708) exposure detection, self-signed / untrusted TLS certificate |
| vnc | 5900–5903 /tcp | `modules/vnc.py` | No-authentication access, RealVNC authentication-bypass exposure (CVE-2006-2369), opt-in weak/guessable password |
| winrm | 5985, 5986 /tcp | `modules/web.py` | Windows Remote Management (WinRM/WS-Man) service exposure and transport posture |

## Mail services

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| smtp | 25, 465, 587 /tcp | `modules/smtp.py` | Open mail relay, user enumeration via VRFY/EXPN/RCPT, missing STARTTLS (cleartext transport), known-vulnerable server versions |
| pop3 | 110, 995 /tcp | `modules/mail.py` | Missing STLS/STARTTLS (cleartext mailbox access), NTLM host/domain disclosure, USER-command username enumeration, opt-in weak/default mailbox credentials |
| imap | 143, 993 /tcp | `modules/mail.py` | Missing STARTTLS (cleartext mailbox access), NTLM host/domain disclosure, opt-in weak/default mailbox credentials |

## Directory, name resolution & Windows infrastructure

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| dns | 53 /tcp | `modules/dns.py` | Zone transfer (AXFR) allowed, open recursion, version/NSID disclosure, cache snooping, DNSSEC not deployed |
| netbios | 137 /udp | `modules/netbios.py` | NetBIOS Name Service name/host information disclosure |
| msrpc | 135 /tcp | `modules/msrpc.py` | Exposed MSRPC endpoint mapper and enumerable RPC endpoints |
| ldap | 389, 636, 3268, 3269 /tcp | `modules/ldap.py` | Anonymous bind permitted, directory served over cleartext (no LDAPS/StartTLS enforcement) |
| kerberos | 88 /tcp | `modules/kerberos.py` | Exposed KDC / realm and domain-controller disclosure, username enumeration, AS-REP-roastable accounts (pre-auth disabled) — detection only |
| smb | 139, 445 /tcp | `modules/smb.py` | SMB signing not required, legacy SMBv1 enabled, anonymous/null-session information disclosure, shares readable without authentication, MS17-010 (EternalBlue) and MS08-067 exposure detection |
| snmp | 161 /udp | `modules/snmp.py` | Default/guessable community strings, cleartext v1/v2c exposure, system-information disclosure, writable community string detection (never written to) |

## Time synchronization

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| ntp | 123 /udp | `modules/ntp.py` | monlist amplification/information disclosure exposure, system-variable and version disclosure (mode 6/7) |

## File sharing

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| nfs | 111, 2049 /tcp | `modules/nfs.py` | World-readable / over-exposed NFS exports, rpcbind/portmapper information disclosure |
| afp | 548 /tcp | `modules/fileshare.py` | Apple Filing Protocol share and server information disclosure |
| rsync | 873 /tcp | `modules/fileshare.py` | Anonymous rsync module access |
| tftp | 69 /udp | `modules/fileshare.py` | Exposed, unauthenticated TFTP file-transfer service |

## Legacy UNIX services

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| finger | 79 /tcp | `modules/legacy_unix.py` | Finger user enumeration / information disclosure |
| rservices | 512, 513, 514 /tcp | `modules/legacy_unix.py` | Berkeley r-services (rexec/rlogin/rsh) enabled — cleartext and host-trust exposure |
| ident | 113 /tcp | `modules/legacy_unix.py` | Ident service information disclosure |
| x11 | 6000, 6001 /tcp | `modules/legacy_unix.py` | X11 server open access (no authentication) |

## Databases (SQL)

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| mysql | 3306 /tcp | `modules/databases.py` | Root/empty-password exposure and reachable authentication surface (opt-in credential checks) |
| mssql | 1433 /tcp | `modules/databases.py` | `sa` empty/weak-password exposure and reachable authentication surface (opt-in credential checks) |
| postgres | 5432 /tcp | `modules/databases.py` | Default/`trust` authentication exposure and reachable authentication surface |
| oracle | 1521–1529 /tcp | `modules/oracle.py` | SID enumeration, unauthenticated TNS listener (remote administration exposure), default credentials accepted |

## Key-value, document & search datastores

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| redis | 6379 /tcp | `modules/databases.py` | Redis reachable without authentication |
| mongodb | 27017, 27018 /tcp | `modules/databases.py` | MongoDB reachable without authentication |
| elasticsearch | 9200, 9300 /tcp | `modules/datastores.py` | Unauthenticated Elasticsearch (data exposure) |
| kibana | 5601 /tcp | `modules/datastores.py` | Unauthenticated Kibana access |
| couchdb | 5984, 6984 /tcp | `modules/datastores.py` | Unauthenticated Apache CouchDB |
| influxdb | 8086 /tcp | `modules/datastores.py` | Unauthenticated InfluxDB access |
| memcached | 11211 /tcp | `modules/datastores.py` | Unauthenticated Memcached (data exposure and UDP-amplification exposure) |
| cassandra | 9042, 9160 /tcp | `modules/datastores.py` | Unauthenticated / default Apache Cassandra access |

## Web & application servers

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| http / https | 80, 443, 8000, 8080, 8443, 8888, 9000 /tcp | `modules/web.py` | Risky HTTP methods, WebDAV enabled, directory listing, missing security headers, exposed `.git`, sensitive endpoints via content discovery, and a hand-off pointer to dedicated web/API application testing |

## Java application services

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| ajp | 8009 /tcp | `modules/java_services.py` | Apache Tomcat AJP "Ghostcat" exposure detection (CVE-2020-1938) |
| rmi | 1098, 1099 /tcp | `modules/java_services.py` | Exposed Java RMI registry / deserialization attack surface |
| weblogic | 7001, 7002 /tcp | `modules/java_services.py` | Exposed Oracle WebLogic T3 / admin surface |

## Containers & orchestration

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| docker | 2375, 2376 /tcp | `modules/containers.py` | Unauthenticated Docker Engine API exposure (remote-control surface; no containers created/exec'd) |
| docker_registry | 5000 /tcp | `modules/containers.py` | Exposed Docker registry / image-catalog disclosure |
| kubernetes | 6443, 8443, 10250, 10255 /tcp | `modules/containers.py` | Anonymous Kubernetes API server / kubelet access |

## Messaging & streaming

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| mqtt | 1883, 8883 /tcp | `modules/messaging.py` | Unauthenticated MQTT broker (anonymous subscribe exposure) |
| amqp | 5671, 5672 /tcp | `modules/messaging.py` | RabbitMQ/AMQP default or anonymous access |
| rabbitmq_mgmt | 15672 /tcp | `modules/messaging.py` | RabbitMQ management console default credentials |
| zookeeper | 2181 /tcp | `modules/messaging.py` | Unauthenticated Apache ZooKeeper |
| kafka | 9092 /tcp | `modules/messaging.py` | Unauthenticated Apache Kafka broker |
| activemq | 61616, 8161 /tcp | `modules/messaging.py` | Apache ActiveMQ web console default credentials |

## Proxies

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| squid | 3128, 8080 /tcp | `modules/proxies.py` | Open HTTP forward proxy |
| socks | 1080 /tcp | `modules/proxies.py` | Open SOCKS proxy |

## Miscellaneous services

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| epmd | 4369 /tcp | `modules/misc_services.py` | Exposed Erlang Port Mapper Daemon (epmd) |
| distcc | 3632 /tcp | `modules/misc_services.py` | Exposed distcc daemon (known command-execution exposure, CVE-2004-2687) — detection only |
| cisco_smi | 4786 /tcp | `modules/misc_services.py` | Exposed, unauthenticated Cisco Smart Install |

## VoIP

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| sip | 5060, 5061 /udp | `modules/voip.py` | SIP service information disclosure, user/extension enumeration |

## Mobile / device debug

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| adb | 5037, 5555 /tcp | `modules/adb.py` | Exposed, unauthenticated Android Debug Bridge (remote-code-execution exposure) — detection only |

## Industrial control systems (OT)

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| modbus | 502 /tcp | `modules/ics.py` | Exposed Modbus/TCP ICS endpoint (read-only identification; no ICS writes) |
| bacnet | 47808 /udp | `modules/ics.py` | Exposed BACnet device (read-only identification) |
| s7comm | 102 /tcp | `modules/ics.py` | Exposed Siemens S7 (ISO-TSAP) PLC (read-only identification) |

## Out-of-band / BMC management

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| ipmi | 623 /udp | `modules/ipmi.py` | IPMI 2.0 Cipher-Zero authentication-bypass exposure, RAKP remote password-hash disclosure (CVE-2013-4786), default BMC administrative credentials |

## Printers (safe)

| Service | Port(s) | Module file | What it checks |
| --- | --- | --- | --- |
| printer | 515, 631, 9100 /tcp | `modules/printer_safe.py` | Exposed raw print port (9100), LPD port (515), and CUPS/IPP admin interface (631) — exposure detection only, **never submits print jobs** |

## Network-scope passive checks

These modules run once per engagement (not per host) with `--net-attacks -I <iface>`, require root,
and are **passive validation only** — they listen and observe, they never poison, answer, or spoof.

| Service | Scope | Module file | What it checks |
| --- | --- | --- | --- |
| llmnr | network (passive) | `modules/net_llmnr.py` | Observes LLMNR / NBT-NS / mDNS name-resolution traffic (via Responder in analyze/`-A` listen-only mode) to confirm the segment is exposed to poisoning — never answers a query |
| ipv6 | network (passive) | `modules/net_ipv6.py` | Observes IPv6 router/DNS behaviour (via `tcpdump`) to confirm exposure to IPv6 DNS-takeover (mitm6-style) attacks — never sends rogue RAs or DHCPv6 replies |

---

> **Coverage evolves.** Modules are added and refined over time, and Netrik auto-discovers any new
> `modules/<name>.py` at runtime, so this reference may lag the code. For the authoritative,
> always-current list of what your installed version checks, run:
>
> ```bash
> ./run.sh --list-modules
> ```
>
> Netrik is for **authorized engagements only** — run it only against systems you own or are
> explicitly contracted to test.
