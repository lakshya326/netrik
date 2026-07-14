"""Database services: MySQL, MSSQL, PostgreSQL, Redis, MongoDB, Elasticsearch."""
from __future__ import annotations

import re
from typing import List

from modules.base import BaseModule


class MySQLModule(BaseModule):
    name = "mysql"
    ports = [3306]
    proto = "tcp"
    service_hints = ["mysql", "mariadb"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; MySQL checks skipped")
            return findings
        out = self.nmap(svc, scripts="mysql-info,mysql-empty-password,mysql-users,"
                                     "mysql-databases").out
        if re.search(r"mysql-empty-password.*(account has empty password|root account)",
                     out, re.I | re.S) or re.search(r"Valid credentials:.*root:", out, re.I):
            findings.append(self.finding(
                svc,
                title="MySQL Root Account with Empty Password",
                description=("This MySQL/MariaDB instance exposes a highly privileged account — "
                             "typically `root` — whose row in the server's internal `mysql.user` "
                             "grant table carries an empty `authentication_string` (historically the "
                             "`Password` column), so the authentication handler completes the "
                             "connection handshake when an empty password is supplied. The condition "
                             "almost always originates from a fresh package installation where the "
                             "operator never ran `mysql_secure_installation`, or from an "
                             "administrative grant bound to a wildcard host such as `'root'@'%'` "
                             "instead of `'root'@'localhost'`, which extends the passwordless login "
                             "from the loopback interface to the entire reachable network. Because "
                             "MySQL derives every privilege decision from the `mysql.user`, "
                             "`mysql.db`, and `mysql.tables_priv` grant tables, a passwordless `root` "
                             "inherits all global privileges — including `SUPER`, `FILE`, `PROCESS`, "
                             "and `GRANT OPTION`. Any host able to open a TCP session to the MySQL "
                             "port therefore gains full database-administrator control with no "
                             "credential barrier at all. This is not a guessing or brute-force "
                             "weakness: the server actively grants open access, so exploitation is "
                             "instantaneous and leaves little authentication-failure evidence in the "
                             "logs."),
                cwe="CWE-521: Weak Password Requirements",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Confirm the service is MySQL/MariaDB by running `nmap -sV -p {svc.port} {svc.ip}` and noting the version banner in the output.",
                    f"Run `nmap -p {svc.port} --script mysql-empty-password {svc.ip}` and observe a line reporting that an account (for example `root`) has an empty password, which confirms the passwordless login.",
                    f"Manually verify by running `mysql -h {svc.ip} -P {svc.port} -u root --password=` and confirm you reach the `mysql>` prompt without being challenged for a password.",
                    "Run `SELECT CURRENT_USER(), @@version;` and confirm the session is authenticated as `root` on the target instance.",
                    "Run `SHOW DATABASES;` to enumerate the schemas reachable through this account and gauge which application and system databases are exposed.",
                    "Run `SELECT user, host, authentication_string FROM mysql.user;` to identify every account with a blank credential and confirm how broadly the weakness applies (read-only; no data is modified).",
                    "Run `SHOW GRANTS;` and check for `FILE` and `SUPER` privileges, which indicate the account can read/write server files and reconfigure the instance — evidence of the blast radius without exploiting it.",
                ],
                impact="With administrator-level access an attacker can read, alter, or delete every "
                       "schema on the instance — application user tables, password hashes, session "
                       "tokens, PII, and financial records — and can silently plant backdoors by "
                       "modifying application data or stored routines. The `FILE` privilege allows "
                       "reading arbitrary server files (for example `/etc/passwd` or application "
                       "configuration containing further secrets) via `LOAD_FILE()`, and writing "
                       "attacker-controlled content via `INTO OUTFILE`, a well-established path to "
                       "web-shell placement and, with UDF injection, native OS command execution on "
                       "the database host. Credentials and connection strings recovered from "
                       "application tables are routinely reused for domain accounts, cloud consoles, "
                       "and other database servers, turning a single flat-network foothold into "
                       "lateral movement across the estate. Because the account is `root`, the "
                       "attacker can also create new privileged logins to guarantee persistence even "
                       "after the original weakness is noticed.",
                remediation="Immediately set a strong, unique password for every administrative "
                            "account (`ALTER USER 'root'@'localhost' IDENTIFIED BY "
                            "'<strong-secret>';`) and run `mysql_secure_installation`, which removes "
                            "anonymous accounts, blank passwords, and the test database. Eliminate "
                            "wildcard-host administrative grants — bind `root` and other DBA "
                            "accounts to `'localhost'` only and drop any `'root'@'%'` rows so remote "
                            "administrative login is impossible. Add `bind-address = 127.0.0.1` (or "
                            "a dedicated management interface) in `my.cnf` so the daemon does not "
                            "listen on the general LAN, and restrict TCP 3306 with host firewall "
                            "rules to explicitly authorized application servers. As defense in "
                            "depth, adopt least-privilege application accounts scoped to their own "
                            "schema, enable the audit log (`audit_log` / MariaDB `server_audit`) to "
                            "record authentication and DDL events, and alert on new privileged-user "
                            "creation and unusual `FILE`/`OUTFILE` activity.",
                evidence=self.grab(out, "mysql-empty-password") or self.grab(out, "mysql-info"),
                references=["https://cwe.mitre.org/data/definitions/521.html",
                            "https://dev.mysql.com/doc/refman/8.0/en/security-guidelines.html"],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} MySQL: no anonymous/empty-password access")
        return findings


class MSSQLModule(BaseModule):
    name = "mssql"
    ports = [1433]
    proto = "tcp"
    service_hints = ["ms-sql", "mssql"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; MSSQL checks skipped")
            return findings
        out = self.nmap(svc, scripts="ms-sql-info,ms-sql-ntlm-info,ms-sql-empty-password",
                        script_args="mssql.instance-all").out
        if re.search(r"ms-sql-empty-password.*(sa|Login Success)", out, re.I | re.S):
            findings.append(self.finding(
                svc,
                title="MSSQL 'sa' Account with Empty/Weak Password",
                description=("This Microsoft SQL Server accepts the built-in `sa` (System "
                             "Administrator) login — or another sysadmin-role account — with an "
                             "empty or trivially weak password, granting complete control of the "
                             "database engine. The `sa` account is a fixed member of the `sysadmin` "
                             "server role and exists whenever the instance runs in Mixed Mode (SQL "
                             "Server and Windows Authentication); leaving it blank or at a default "
                             "typically results from an unattended install, a developer edition "
                             "promoted to production, or a legacy application that required SQL "
                             "authentication. Unlike a stolen Windows credential, `sa` authenticates "
                             "against the SQL Server login layer directly over the Tabular Data "
                             "Stream (TDS) protocol on the service port, so any host on the network "
                             "can attempt the login without touching Active Directory. Once "
                             "authenticated as a sysadmin, an attacker is not confined to data — "
                             "they command the SQL Server service-account context on the underlying "
                             "Windows host. Because `sa` is the single most targeted credential in "
                             "Windows estates, an exposed one is usually found and abused within "
                             "minutes of becoming reachable."),
                cwe="CWE-521: Weak Password Requirements",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Fingerprint the instance with `nmap -sV -p {svc.port} --script ms-sql-info {svc.ip}` and note the SQL Server version and instance name in the output.",
                    f"Run `nmap -p {svc.port} --script ms-sql-empty-password {svc.ip}` and observe a `Login Success` result for `sa` (or another account), which confirms the empty/weak password.",
                    f"Manually authenticate with `impacket-mssqlclient sa@{svc.ip}` using a blank password, or `sqlcmd -S {svc.ip} -U sa -P ''`, and confirm you reach the SQL prompt.",
                    "Run `SELECT @@version, SYSTEM_USER, IS_SRVROLEMEMBER('sysadmin');` and confirm the return value `1`, proving the session holds sysadmin rights.",
                    "Run `SELECT name FROM sys.databases;` to enumerate the databases reachable through this login and gauge which application data is exposed.",
                    "Run `SELECT name, type_desc, is_disabled FROM sys.server_principals WHERE type IN ('S','U');` to review other logins and confirm the scope of the exposure (read-only; nothing is changed).",
                    "Run `EXEC sp_configure 'xp_cmdshell';` (read-only) and note whether the `xp_cmdshell` extended stored procedure is enabled, which indicates a direct path to OS command execution without invoking it.",
                ],
                impact="A sysadmin-level `sa` login yields full read/write control over every "
                       "database on the instance — customer records, credentials, and business data "
                       "can be exfiltrated, altered, or destroyed at will. More seriously, SQL "
                       "Server ships the `xp_cmdshell` extended stored procedure plus OLE-automation "
                       "and CLR facilities that let a sysadmin execute arbitrary operating-system "
                       "commands as the SQL Server service account; where that account is "
                       "over-privileged (a local admin or a domain account), this converts database "
                       "access into full host takeover and a launch point for lateral movement. An "
                       "attacker can harvest Windows credentials from the host, pivot to other "
                       "servers via the service account's domain rights, and — because `sa` can "
                       "create logins and jobs — establish durable persistence through SQL Agent "
                       "jobs or new sysadmin accounts. In many breaches an exposed `sa` is the "
                       "single pivot that leads to domain-wide compromise and ransomware deployment "
                       "across the estate.",
                remediation="Set a long, random password on `sa` and, wherever the application "
                            "permits, disable the account entirely (`ALTER LOGIN sa DISABLE;`) after "
                            "migrating services to Windows/Azure AD authentication, which removes "
                            "the SQL-login attack surface. Switch the instance to Windows "
                            "Authentication mode where possible and audit `sys.server_principals` "
                            "for any other SQL logins carrying blank or shared passwords. Keep "
                            "`xp_cmdshell`, OLE automation, and CLR disabled via `sp_configure` "
                            "unless a documented need exists, and run the SQL Server service under a "
                            "low-privilege dedicated (gMSA) account that is not a local or domain "
                            "administrator, so a compromise cannot trivially escalate to the host. "
                            "Restrict the service port to authorized application hosts with a "
                            "firewall, enable SQL Server login auditing (failed and successful "
                            "logins) and an Extended Events session for privilege changes, and alert "
                            "on new sysadmin membership and `xp_cmdshell` enablement.",
                evidence=self.grab(out, "empty-password") or self.grab(out, "ms-sql-info"),
                references=["https://cwe.mitre.org/data/definitions/521.html",
                            "https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/security-considerations-for-a-sql-server-installation"],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} MSSQL: no empty-password login")
        return findings


class PostgreSQLModule(BaseModule):
    name = "postgres"
    ports = [5432]
    proto = "tcp"
    service_hints = ["postgresql", "postgres"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        # Try a trust-auth (no password) connection with psql if available.
        if self.have("psql"):
            for user in ("postgres",):
                # -w = never prompt; succeeds only if the server uses 'trust' auth
                # or no password is required for this account.
                r = self.sh(["psql", "-h", svc.ip, "-p", str(svc.port), "-U", user,
                             "-w", "-c", "SELECT version();", "postgres"], timeout=30)
                if "PostgreSQL" in r.out and "version" in r.out.lower():
                    findings.append(self.finding(
                        svc,
                        title="PostgreSQL Accessible with Default/Trust Authentication",
                        description=("PostgreSQL authenticates every incoming connection against the "
                                     "ordered rules in its `pg_hba.conf` host-based access file, and "
                                     "this server accepted a session for the built-in superuser role "
                                     f"('{user}') with no valid credential. This occurs when the "
                                     "matching rule specifies the `trust` authentication method — "
                                     "which performs no password check whatsoever — or when the role "
                                     "was left with a blank or default password under "
                                     "`md5`/`scram-sha-256`. The `trust` method is intended only for "
                                     "the loopback interface during initial setup, yet is routinely "
                                     "left applied to a broad rule such as "
                                     "`host all all 0.0.0.0/0 trust`, which authorises any host on "
                                     "the network to connect as a database superuser. Because the "
                                     "superuser role owns the entire cluster, an attacker inheriting "
                                     "it can read and modify every database, change server "
                                     "configuration, and reach the underlying operating system. Any "
                                     "host able to open a TCP session to the PostgreSQL port "
                                     "therefore gains full control of the data and a strong foothold "
                                     "on the host, with no authentication barrier."),
                        cwe="CWE-287: Improper Authentication",
                        cvss_score=9.8,
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        steps=[
                            f"Connect with `psql -h {svc.ip} -p {svc.port} -U {user} -w -c 'SELECT version();' postgres` and note that the version banner returns without any password prompt.",
                            "Observe that the connection succeeds with the `-w` (never-prompt) flag, which proves the server used `trust` authentication or accepted a blank password rather than issuing a challenge.",
                            f"Confirm the role's privileges with `psql -h {svc.ip} -U {user} -c 'SELECT current_user, usesuper FROM pg_user WHERE usename = current_user;' postgres` and note `usesuper = t`.",
                            "Run `\\l` to list every database in the cluster and gauge which application schemas are exposed.",
                            "Run `SHOW hba_file; SHOW config_file;` to locate the authentication and configuration files and confirm the scope of the misconfiguration (read-only).",
                            "Run `SELECT rolname FROM pg_roles WHERE rolsuper;` to enumerate all superuser roles reachable through this access, without modifying any data.",
                        ],
                        impact="Superuser access to the cluster exposes every database it hosts — "
                               "application data, credentials, tokens, and PII can be read, altered, "
                               "or dropped without restriction. PostgreSQL superusers can also "
                               "execute operating-system commands on the database host: "
                               "`COPY ... TO/FROM PROGRAM` runs arbitrary shell commands as the "
                               "`postgres` service account, and untrusted procedural languages or "
                               "extensions (`plpython3u`, `plperlu`, or a malicious C extension "
                               "loaded from a superuser-writable directory) provide equivalent code "
                               "execution. From there an attacker reads local files, harvests "
                               "further credentials from `pg_hba.conf` and application configs, and "
                               "pivots to other hosts — connection strings recovered from "
                               "application tables are commonly reused across services. A superuser "
                               "can also create new roles and alter `pg_hba.conf` to lock in "
                               "persistence, so the compromise survives a naive password reset.",
                        remediation="Replace every `trust` rule in `pg_hba.conf` with "
                                    "`scram-sha-256` and set a strong password on `postgres` and all "
                                    "other roles (`ALTER ROLE postgres PASSWORD '<strong-secret>';`), "
                                    "reserving `trust`/`peer` for genuine local-socket use only. "
                                    "Scope host rules to specific source CIDRs and databases rather "
                                    "than `0.0.0.0/0`, then reload with `SELECT pg_reload_conf();`. "
                                    "Set `listen_addresses` in `postgresql.conf` to `localhost` or a "
                                    "dedicated management interface so the daemon is not exposed on "
                                    "the general LAN, and firewall TCP 5432 to authorized "
                                    "application servers. As defense in depth, run applications "
                                    "under non-superuser roles with least-privilege grants, disable "
                                    "or tightly control untrusted PLs and `COPY ... PROGRAM`, enable "
                                    "`log_connections`/`log_disconnections` and `pgaudit`, and alert "
                                    "on new superuser roles and configuration reloads.",
                        evidence=r.out[:500],
                        references=["https://cwe.mitre.org/data/definitions/287.html",
                                    "https://www.postgresql.org/docs/current/auth-pg-hba-conf.html"],
                    ))
                    break
        if not findings:
            self.log(f"{svc.ip}:{svc.port} PostgreSQL: no default-auth access (or psql absent)")
        return findings


class RedisModule(BaseModule):
    name = "redis"
    ports = [6379]
    proto = "tcp"
    service_hints = ["redis"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        out = ""
        if self.have("redis-cli"):
            out = self.sh(["redis-cli", "-h", svc.ip, "-p", str(svc.port), "INFO", "server"],
                          timeout=30).out
        elif self.have("nmap"):
            out = self.nmap(svc, scripts="redis-info").out

        unauth = ("redis_version" in out.lower() or re.search(r"# Server", out)) and \
                 "NOAUTH" not in out and "Authentication required" not in out
        if unauth:
            findings.append(self.finding(
                svc,
                title="Redis Accessible Without Authentication",
                description=("This Redis instance accepts and executes commands from any client that "
                             "can reach its port without first requiring an `AUTH` handshake, "
                             "meaning no `requirepass` directive or ACL is configured. Redis was "
                             "designed to run inside a trusted application tier and historically "
                             "shipped with no authentication and, before protected-mode existed, "
                             "bound to all interfaces — so an instance exposed on a routable network "
                             "address grants complete, unauthenticated access to its keyspace over "
                             "the plaintext RESP protocol. Beyond reading and tampering with every "
                             "cached key (which frequently holds session tokens, cached "
                             "credentials, rate-limit state, and application objects), an attacker "
                             "with `CONFIG` access can weaponise Redis's own persistence machinery: "
                             "`CONFIG SET dir` and `CONFIG SET dbfilename` followed by `SAVE`/"
                             "`BGSAVE` writes attacker-controlled content to an arbitrary filesystem "
                             "path as the Redis user — the classic route to dropping an "
                             "`authorized_keys` entry, a cron job, or a web shell. Newer builds "
                             "additionally expose `MODULE LOAD` and a Lua scripting engine, and the "
                             "`SLAVEOF`/`REPLICAOF` replication feature has been abused to load "
                             "malicious modules for direct remote code execution. Because the "
                             "service announces open access, exploitation requires only network "
                             "reachability and no credentials at all."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Connect with `redis-cli -h {svc.ip} -p {svc.port}` and confirm the client attaches without being prompted for a password.",
                    "Run `PING` and observe the server reply `PONG` returned without any `AUTH`, confirming no authentication is enforced (a protected instance would answer `NOAUTH Authentication required`).",
                    "Run `INFO server` and note the `redis_version`, OS, and process details returned to an unauthenticated client.",
                    "Run `CONFIG GET requirepass` and confirm the returned value is empty, proving no password is set.",
                    "Run `ACL WHOAMI` (Redis 6+) and observe you are operating as the `default` user with full command access.",
                    "Run `CONFIG GET dir` and `CONFIG GET dbfilename` (read-only) and note that write access to these directives indicates the persistence-based RCE path is available — do NOT actually write files on a production system.",
                    "Run `DBSIZE` and `INFO keyspace` to gauge how much data is exposed across the databases without reading or altering key contents.",
                ],
                impact="Any attacker on the network can read and modify the entire keyspace, which "
                       "in typical deployments contains session identifiers, cached user records, "
                       "authentication tokens, and application state — disclosure enables session "
                       "hijacking and account takeover, while tampering can corrupt business logic "
                       "or poison cached authorization decisions. Where the Redis process can write "
                       "to a sensitive location, the `CONFIG SET dir`/`SAVE` technique escalates to "
                       "remote code execution: an attacker writes an SSH `authorized_keys` file, a "
                       "cron entry, or a web shell and gains a shell as the Redis service account on "
                       "the host. From that foothold they harvest further credentials, pivot to the "
                       "application servers that trust this cache, and move laterally across the "
                       "environment. Even without RCE an attacker can issue `FLUSHALL` to wipe the "
                       "cache and disrupt every dependent service, and unauthenticated Redis has "
                       "repeatedly been mass-targeted by automated cryptomining and ransomware "
                       "campaigns.",
                remediation="Set a strong `requirepass` value (or, on Redis 6+, define "
                            "least-privilege ACL users with `ACL SETUSER` and disable the `default` "
                            "user) so every client must authenticate before issuing commands. Bind "
                            "the service to the loopback or a dedicated management interface "
                            "(`bind 127.0.0.1 ::1`) and ensure `protected-mode yes` is enabled, then "
                            "firewall the port so only authorized application hosts can reach it. "
                            "Use the `rename-command` directive to disable dangerous administrative "
                            "commands — mapping `CONFIG`, `SAVE`, `FLUSHALL`, and `MODULE` to empty "
                            "names removes the persistence-to-RCE path — and run Redis under an "
                            "unprivileged account with no write access to SSH, cron, or web-root "
                            "directories. Enable TLS (`tls-port`) when the cache is reached across "
                            "hosts, and monitor for unexpected `CONFIG SET`, `SLAVEOF`/`REPLICAOF`, "
                            "and `MODULE LOAD` commands as high-fidelity indicators of exploitation.",
                evidence=out[:600],
                references=["https://cwe.mitre.org/data/definitions/306.html",
                            "https://redis.io/docs/management/security/"],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} Redis: authentication appears required")
        return findings


class MongoDBModule(BaseModule):
    name = "mongodb"
    ports = [27017, 27018]
    proto = "tcp"
    service_hints = ["mongod", "mongodb"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; MongoDB checks skipped")
            return findings
        out = self.nmap(svc, scripts="mongodb-info,mongodb-databases").out
        if re.search(r"mongodb-databases", out) and re.search(r"totalSize|databases", out) \
                and "Unauthorized" not in out and "requires authentication" not in out.lower():
            findings.append(self.finding(
                svc,
                title="MongoDB Accessible Without Authentication",
                description=("This MongoDB deployment runs with access control disabled, so the "
                             "server answers administrative and data commands — including "
                             "enumerating databases — from any client that connects, with no "
                             "credential required. MongoDB's default configuration historically "
                             "bound to all interfaces and shipped with `security.authorization` "
                             "disabled; when such an instance is placed on a routable network "
                             "without a compensating firewall, its entire dataset becomes readable "
                             "and writable over the MongoDB wire protocol. An attacker can iterate "
                             "every database and collection with `show dbs` and "
                             "`db.<collection>.find()`, dumping application records, credentials, "
                             "and PII in bulk. Because no authentication context exists, the same "
                             "access permits unrestricted writes and drops, and it is trivial to "
                             "script a full exfiltration or a destructive overwrite. Exposed "
                             "authentication-free MongoDB has been the target of repeated automated "
                             "ransom campaigns that copy or delete collections and leave a ransom "
                             "note, so an instance in this state is at immediate risk."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Fingerprint the service with `nmap -sV -p {svc.port} {svc.ip}` and confirm the banner identifies MongoDB and its version.",
                    f"Run `nmap -p {svc.port} --script mongodb-databases {svc.ip}` and observe the script listing database names and `totalSize` with no `Unauthorized`/`requires authentication` error, confirming open access.",
                    f"Manually connect with `mongosh --host {svc.ip}:{svc.port}` and confirm the shell attaches without prompting for credentials.",
                    "Run `show dbs;` and observe the application databases enumerated, which proves unauthenticated data access.",
                    "Run `db.runCommand({connectionStatus: 1});` and confirm `authInfo.authenticatedUsers` is an empty array, demonstrating the session carries no authenticated identity.",
                    "For one non-sensitive database, run `db.getSiblingDB('<db>').getCollectionNames();` to gauge the structure and scale of exposed data without reading or altering document contents.",
                ],
                impact="An attacker gains full, unauthenticated read and write access to every "
                       "database and collection on the instance — application records, user "
                       "accounts, credentials, session data, and PII can be dumped in bulk and "
                       "exfiltrated. The same access allows silent tampering (altering records, "
                       "injecting fraudulent data) and outright destruction: an attacker can drop "
                       "collections or overwrite documents, and automated ransom crews routinely "
                       "copy the data, wipe it, and leave a payment demand. Credentials and API "
                       "keys recovered from the exposed documents are frequently valid elsewhere, "
                       "enabling lateral movement into application back ends and cloud services. "
                       "Because there is no authentication, none of this activity is attributable "
                       "to a user account, and the loss of confidentiality, integrity, and "
                       "availability is total for the data this instance holds.",
                remediation="Enable access control by setting `security.authorization: enabled` in "
                            "`mongod.conf` (or launching with `--auth`), then create a user "
                            "administrator and per-application users scoped with role-based access "
                            "control granting only the required actions on the required databases. "
                            "Bind the daemon to the loopback or a dedicated management interface via "
                            "`net.bindIp` (never `0.0.0.0` on an exposed segment) and firewall the "
                            "MongoDB port to authorized application hosts only. Enable TLS for "
                            "client and intra-cluster traffic (`net.tls.mode: requireTLS`) so data "
                            "and credentials are not exposed on the wire, and keep the server "
                            "patched. As defense in depth, enable auditing on Enterprise builds (or "
                            "centralize `mongod` logs), alert on authentication being disabled and "
                            "on `dropDatabase`/`dropCollection` operations, and verify that recent, "
                            "offline backups exist so a destructive ransom event is recoverable.",
                evidence=self.grab(out, "mongodb", 700),
                references=["https://cwe.mitre.org/data/definitions/306.html",
                            "https://www.mongodb.com/docs/manual/administration/security-checklist/"],
            ))
        else:
            self.log(f"{svc.ip}:{svc.port} MongoDB: authentication appears required")
        return findings
