"""Oracle Database TNS listener (1521, 1522-1529) service checks.

Detection/validation only. The module fingerprints the TNS listener version,
enumerates SIDs/service names, and flags a listener that answers remote
administrative (`status`) commands without a listener password. It never issues
listener-altering commands (set/stop/reload) and runs no destructive queries.
"""
from __future__ import annotations

import os
import re
import tempfile
import time
from typing import List

from core.finding import Finding
from modules.base import BaseModule


class OracleModule(BaseModule):
    name = "oracle"
    ports = [1521, 1522, 1523, 1524, 1525, 1526, 1527, 1528, 1529]
    proto = "tcp"
    service_hints = ["oracle", "oracle-tns", "ncube-lm"]

    NSE = "oracle-tns-version,oracle-sid-brute"

    # Tokens that appear in listener status output but are not SIDs/services.
    _SID_NOISE = {
        "local", "server", "handler", "listener", "dedicated", "ready",
        "status", "blocked", "unknown", "remote", "loopback",
    }

    # Well-known Oracle default accounts (used only in the opt-in cred path).
    DEFAULT_ACCOUNTS = [
        ("system", "manager"),
        ("scott", "tiger"),
        ("sys", "change_on_install"),
        ("dbsnmp", "dbsnmp"),
    ]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"

        nmap_out = ""
        if self.have("nmap"):
            nmap_out = self.nmap(svc, scripts=self.NSE).out
        else:
            self.note(svc, "nmap not installed; oracle-tns-version/oracle-sid-brute skipped")

        # tnscmd10g is the specialist tool for querying the TNS listener directly
        # (remote status/version). It is required to assert an unauthenticated
        # listener; without it we fall back to nmap NSE for versioning only.
        tns_status = ""
        tns_version = ""
        if self.have("tnscmd10g"):
            tns_status = self.sh(
                ["tnscmd10g", "status", "-h", svc.ip, "-p", str(svc.port)], timeout=60).out
            tns_version = self.sh(
                ["tnscmd10g", "version", "-h", svc.ip, "-p", str(svc.port)], timeout=60).out
        else:
            self.note(svc, "tnscmd10g not installed; remote TNS listener status check limited "
                           "to nmap NSE (unauthenticated-listener check skipped)")

        combined = "\n".join((nmap_out, tns_status, tns_version))

        if not combined.strip():
            self.note(svc, "no Oracle TNS tooling (nmap/tnscmd10g) produced output; skipped")
            return findings

        # 1) SID / service-name enumeration ---------------------------------
        sids = self._collect_sids(nmap_out, tns_status, tns_version)
        if sids:
            shown = ", ".join(sorted(sids)[:12])
            findings.append(self.finding(
                svc,
                title="Oracle SID Enumeration",
                description=(
                    "An Oracle instance is addressed through the TNS (Transparent "
                    "Network Substrate) listener by naming a System Identifier (SID) or "
                    "service name in the connect descriptor; the SID is the routing key "
                    "that tells the listener which database instance should receive a "
                    "session, and without a valid one no login attempt can even begin. "
                    "This listener disclosed valid SIDs and service names to an "
                    "unauthenticated client, either by returning them directly in a "
                    "remote `status`/`services` response or by leaking their validity "
                    "through the TNS error channel: a guessed but unregistered SID draws "
                    "`ORA-12505` (listener does not currently know of the SID) while a "
                    "real one lets the connection proceed to the password prompt, and "
                    "nmap's oracle-sid-brute weaponises exactly this distinction against "
                    "a built-in wordlist. Listeners that have not enabled admin "
                    "restrictions or valid-node checking hand the full service registry "
                    "to anyone who asks, and even hardened ones stay distinguishable "
                    "through those differing error codes. Because the SID is the "
                    "mandatory first parameter of every authentication attempt, its "
                    "exposure converts a blind, unnamed target into a precisely "
                    "addressable one and directly enables the default-credential and "
                    f"password-spray attacks that follow. Discovered: {shown}."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the TNS listener is live and fingerprint it: `nmap -p {svc.port} -sV --script oracle-tns-version {svc.ip}`, which returns the `TNSLSNR ... Version` banner.",
                    f"Enumerate SIDs against the built-in dictionary: `nmap -p {svc.port} --script oracle-sid-brute {svc.ip}`.",
                    f"Read the `oracle-sid-brute` block: every SID the listener recognises is listed (e.g. {shown}), and each is a database it will route connections to.",
                    f"Corroborate directly against the listener: `tnscmd10g status -h {svc.ip} -p {svc.port}` and read the `SERVICE_NAME`/`INSTANCE_NAME`/`SID_NAME` fields from the `(DESCRIPTION=...)` response.",
                    f"Verify a SID is real without guessing a password by attempting a bogus login and reading the error code: `sqlplus -L nouser/nopass@//{svc.ip}:{svc.port}/<SID>` returns `ORA-01017` (bad credentials, so the SID exists) for a valid SID versus `ORA-12505` (SID unknown) for an invalid one.",
                    "Gauge blast radius by counting the distinct service names disclosed; each named instance is an independently attackable database that inherits this same exposure.",
                ],
                impact=(
                    "A valid SID is the last piece of target-specific knowledge standing "
                    "between an unauthenticated attacker on the network and a live "
                    "authentication prompt on the database. With it the attacker can point "
                    "default-credential checks (SYSTEM/manager, DBSNMP/dbsnmp, SCOTT/tiger) "
                    "and password-spraying tools straight at each named instance, and can "
                    "attempt SID-scoped exploits and privilege attacks that are impossible "
                    "without knowing the instance name. Where the SID also reveals the "
                    "application or environment it belongs to (for example a name containing "
                    "PROD, HR, or FIN) it hands the attacker a prioritised target list, "
                    "focusing effort on the most sensitive databases first. Combined with the "
                    "default-credential and unauthenticated-listener weaknesses commonly "
                    "found alongside it, SID disclosure is typically the opening move in a "
                    "chain that ends in full database and host compromise."),
                remediation=(
                    "Restrict who can reach the listener at the network layer first: enable "
                    "`TCP.VALIDNODE_CHECKING=YES` with a `TCP.INVITED_NODES` allowlist in "
                    "`sqlnet.ora` so only named application and management hosts complete a "
                    f"TNS handshake, and firewall port {svc.port} to those same hosts. Set "
                    "`ADMIN_RESTRICTIONS_<listener>=ON` in `listener.ora` so the listener "
                    "refuses the remote `status`/`services` commands that dump the service "
                    "registry. Avoid predictable, self-describing SIDs and prefer service "
                    "names registered through secure dynamic registration over static "
                    "`SID_LIST_<listener>` entries that advertise every instance. Keep the "
                    "listener and database patched to the current Oracle Critical Patch "
                    "Update, and monitor the listener log for repeated `ORA-12505` errors "
                    "from a single source, which is the signature of SID brute-forcing."),
                evidence=(self.grab(nmap_out, "oracle-sid-brute")
                          or self.grab(tns_status, "SERVICE")
                          or shown),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://nmap.org/nsedoc/scripts/oracle-sid-brute.html",
                    "https://docs.oracle.com/en/database/oracle/oracle-database/19/netag/configuring-and-administering-oracle-net-listener.html",
                ],
            ))

        # 2) TNS listener version + known-CVE correlation -> note ------------
        version = self._version(combined)
        if version:
            note = (f"TNS listener version {version} detected. Correlate against Oracle "
                    "Critical Patch Updates. Notably 10g/11g listeners are frequently "
                    "affected by CVE-2012-1675 (TNS Poison / remote data-registration) when "
                    "unpatched and without VALID_NODE_CHECKING / dynamic-registration "
                    "restrictions; verify the patch level and mitigations. "
                    "Ref: https://nvd.nist.gov/vuln/detail/CVE-2012-1675")
            self.note(svc, note)
            self.log(f"{loc} Oracle: TNS listener version {version} (see coverage note)")

        # 3) Unauthenticated TNS listener (remote status, no password) ------
        if self._status_unauthenticated(tns_status):
            findings.append(self.finding(
                svc,
                title="Oracle TNS Listener Unauthenticated (Remote Administration)",
                description=(
                    "The Oracle TNS listener answered a `status` administration command "
                    "issued from across the network and returned its complete internal "
                    "state (registered services and instances, VSNNUM/version, connection "
                    "handlers, and endpoint addresses) without demanding a listener "
                    "password or any credential. On a correctly hardened listener the "
                    "administrative command set (`status`, `services`, `set`, `reload`, "
                    "`stop`) is reachable only via local OS authentication (the default and "
                    "enforced behaviour since 11g through `LOCAL_OS_AUTHENTICATION`) or is "
                    "gated by a listener password together with "
                    "`ADMIN_RESTRICTIONS_<listener>=ON`; here none of those controls is in "
                    "force. The same weakness that exposes read-only `status` almost always "
                    "exposes remote service registration, because both depend on the "
                    "listener trusting unauthenticated TNS control packets. That "
                    "registration path is the basis of CVE-2012-1675, the 'TNS Poison' "
                    "attack, in which an attacker registers a rogue instance for a "
                    "legitimate service name and the listener load-balances a share of real "
                    "client sessions to the attacker, yielding a transparent "
                    "man-in-the-middle over live database traffic. An unauthenticated "
                    "attacker therefore gains both a full inventory of the databases behind "
                    "the listener and, on unpatched or misconfigured versions, a route to "
                    "hijack their sessions."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[
                    f"Send a remote administrative status request to the listener: `tnscmd10g status -h {svc.ip} -p {svc.port}`.",
                    "Observe that a full status payload is returned, a `(DESCRIPTION=...)` block carrying `VSNNUM=`, registered `(SERVICE=...)`/`INSTANCE` entries and `HANDLER` data, with no password prompt and no `TNS-01169`/`TNS-01189` authentication error, which confirms the administrative interface is unauthenticated.",
                    f"Retrieve the listener version the same way: `tnscmd10g version -h {svc.ip} -p {svc.port}`, and note the `VSNNUM`/`TNSLSNR ... Version` string for CVE correlation.",
                    f"Cross-check with nmap: `nmap -p {svc.port} --script oracle-tns-version {svc.ip}` should report the same version, corroborating the tnscmd10g result.",
                    "Map the exposure by reading every service and instance name from the status block; each is a database whose sessions could be targeted if remote registration is also open.",
                    "Do NOT issue any state-changing command (`set`, `stop`, `reload`, or a service `register`); the passwordless `status` response alone proves the missing authentication, and the finding is recorded as detection-only.",
                ],
                impact=(
                    "With no credential at all, an attacker on the network obtains a "
                    "complete inventory of the databases this listener fronts (service "
                    "names, instance names, versions, and handler endpoints), which is the "
                    "reconnaissance needed to aim credential and exploit attacks at each "
                    "one. On listeners vulnerable to CVE-2012-1675 the same unauthenticated "
                    "trust lets the attacker register a rogue instance under a real service "
                    "name; the listener then routes a share of genuine client connections "
                    "to the attacker, who relays them to the real database while capturing "
                    "the plaintext credentials and query results flowing through the "
                    "hijacked session. That man-in-the-middle position harvests application "
                    "and DBA logins in real time and can tamper with the results returned to "
                    "clients. Because those captured credentials are frequently valid for "
                    "other databases, OS accounts, or domain services, a single exposed "
                    "listener commonly becomes the pivot for wider lateral movement and full "
                    "database compromise."),
                remediation=(
                    "Set `ADMIN_RESTRICTIONS_<listener>=ON` in `listener.ora` and rely on "
                    "local OS authentication for listener administration (the default since "
                    "11g via `LOCAL_OS_AUTHENTICATION_<listener>=ON`) so `status`/`set`/"
                    "`reload` are refused over the network; on 10g and earlier also set a "
                    "listener password with `LSNRCTL SET PASSWORD`. Block the TNS Poison "
                    "registration path by forcing registration to the local node only (set "
                    "`SECURE_REGISTER_LISTENER=(IPC)`, or `DYNAMIC_REGISTRATION_LISTENER=OFF` "
                    "where dynamic registration is not needed) and apply Oracle's "
                    "CVE-2012-1675 mitigation plus the current Critical Patch Update, which "
                    "are required because configuration alone does not fully remediate the "
                    "flaw on unpatched builds. Enforce `TCP.VALIDNODE_CHECKING=YES` with a "
                    "`TCP.INVITED_NODES` allowlist in `sqlnet.ora` and firewall the listener "
                    "port so only authorised application and management hosts can reach it. "
                    "Finally enable listener logging (`LOGGING_<listener>=ON`) and monitor it "
                    "for unexpected `status`/register activity or new service registrations "
                    "from untrusted sources."),
                evidence=(self.grab(tns_status, "DESCRIPTION")
                          or tns_status[:600].strip()),
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://nvd.nist.gov/vuln/detail/CVE-2012-1675",
                    "https://www.oracle.com/security-alerts/alert-cve-2012-1675.html",
                ],
            ))

        # 4) Optional opt-in default-credential test ------------------------
        if self.creds_enabled:
            findings += self._cred_test(svc, sids)

        if not findings:
            self.log(f"{loc} oracle: no issues detected")
        return findings

    # ------------------------------------------------------------------ #
    # helpers
    # ------------------------------------------------------------------ #
    def _collect_sids(self, nmap_out: str, tns_status: str, tns_version: str) -> set:
        """Extract SID / service names actually observed in tool output."""
        sids: set = set()

        # nmap oracle-sid-brute prints one SID per continuation line.
        for token in self._nmap_block(nmap_out, "oracle-sid-brute"):
            if re.fullmatch(r"[A-Za-z0-9_.$-]{1,30}", token) \
                    and token.lower() not in self._SID_NOISE:
                sids.add(token)

        # tnscmd10g status/version expose SID/SERVICE/INSTANCE names inline.
        for blob in (tns_status, tns_version):
            for m in re.finditer(
                    r"(?:SID_NAME|SID|SERVICE_NAME|INSTANCE_NAME)\s*=\s*([A-Za-z0-9_.$-]+)",
                    blob, re.I):
                tok = m.group(1)
                if tok.lower() not in self._SID_NOISE:
                    sids.add(tok)
        return sids

    @staticmethod
    def _nmap_block(out: str, script: str) -> List[str]:
        """Return the continuation lines of an nmap NSE script block by name."""
        block: List[str] = []
        capturing = False
        for line in out.splitlines():
            stripped = line.strip()
            if not capturing:
                if script in line and stripped.startswith("|"):
                    capturing = True
                    if ":" in stripped:
                        after = stripped.split(":", 1)[1].strip()
                        if after:
                            block.append(after)
                continue
            # in-block: continuation lines start with '|' or '|_'
            if stripped.startswith("|_"):
                tail = stripped[2:].strip()
                if tail:
                    block.append(tail)
                break
            if stripped.startswith("|"):
                tail = stripped[1:].strip()
                if tail:
                    block.append(tail)
            else:
                break
        return block

    @staticmethod
    def _version(combined: str) -> str:
        """Best-effort TNS listener version string from any tool output."""
        patterns = [
            r"oracle-tns-version.*?Version[:\s]+([0-9]+(?:\.[0-9]+)+)",
            r"Oracle TNS Listener\s+([0-9]+(?:\.[0-9]+)+)",
            r"TNSLSNR for [^\n]*?Version\s+([0-9]+(?:\.[0-9]+)+)",
            r"Version\s+([0-9]+(?:\.[0-9]+)+)\s*-\s*Production",
            r"VSNNUM=\d+.*?Version\s+([0-9]+(?:\.[0-9]+)+)",
        ]
        for pat in patterns:
            m = re.search(pat, combined, re.I | re.S)
            if m:
                return m.group(1)
        return ""

    @staticmethod
    def _status_unauthenticated(tns_status: str) -> bool:
        """True only if a remote status command succeeded with no password."""
        if not tns_status.strip():
            return False
        # A genuine STATUS response carries a DESCRIPTION block plus listener data.
        success = bool(re.search(r"\(DESCRIPTION=", tns_status, re.I)) and bool(
            re.search(r"VSNNUM=|\(SERVICE|ERR=0|HANDLER|INSTANCE", tns_status, re.I))
        # Listeners protected by a password / node checking return these errors.
        protected = re.search(
            r"CODE=11(69|89|90)|TNS-0116[89]|TNS-01189|TNS-01190|"
            r"could not authenticate|password", tns_status, re.I)
        return success and not protected

    # ------------------------------------------------------------------ #
    # opt-in credential test (detection/validation only, throttled)
    # ------------------------------------------------------------------ #
    def _cred_test(self, svc, sids) -> List[Finding]:
        """Try a tiny set of Oracle default accounts via sqlplus, non-destructively.

        Gated on self.creds_enabled by the caller. Requires the Oracle client
        (`sqlplus`) and at least one discovered SID; otherwise it is skipped.
        Throttled: sequential (no parallelism), a short wait between attempts,
        and stop-on-first-success. Connects and immediately `exit`s — no queries.
        """
        if not sids:
            self.note(svc, "default-credential test skipped: no SID discovered to target")
            return []
        if not self.have("sqlplus"):
            self.note(svc, "default-credential test skipped: sqlplus (Oracle client) not installed")
            return []

        # A one-line script guarantees a non-interactive connect-and-quit (no hang,
        # and no data read/written on the target).
        script = None
        try:
            fd = tempfile.NamedTemporaryFile(mode="w", suffix=".sql", delete=False)
            fd.write("exit;\n")
            fd.close()
            script = fd.name

            self.log(f"{svc.ip}:{svc.port} running throttled Oracle default-credential test")
            for sid in sorted(sids)[:3]:
                for user, pw in self.DEFAULT_ACCOUNTS:
                    role = " as sysdba" if user == "sys" else ""
                    conn = f"{user}/{pw}@//{svc.ip}:{svc.port}/{sid}{role}"
                    r = self.sh(["sqlplus", "-L", conn, f"@{script}"], timeout=30)
                    time.sleep(1)  # throttle between attempts
                    if re.search(r"Connected to:", r.out) and "ORA-01017" not in r.out:
                        return [self.finding(
                            svc,
                            title="Oracle Default Credentials Accepted",
                            description=(
                                "The database instance behind this listener authenticated "
                                "a well-known Oracle default account, "
                                f"`{user}` on SID/service `{sid}`, using its factory-set "
                                "password, which means an attacker needs no stolen or "
                                "guessed secret to obtain a valid session. Oracle "
                                "historically shipped a fixed roster of privileged and "
                                "semi-privileged accounts with published passwords "
                                "(SYSTEM/manager, SYS/change_on_install, DBSNMP/dbsnmp, "
                                "SCOTT/tiger, OUTLN and others); these are meant to be "
                                "changed or locked at install time, and older releases "
                                "created them unlocked by default. When the password is "
                                "left at its default the account's privileges are handed to "
                                "anyone who knows the pair, and these pairs sit in every "
                                "password wordlist and are embedded in tools such as nmap, "
                                "hydra, and ODAT. Accounts like SYS and SYSTEM carry DBA or "
                                "SYSDBA authority, so a single default login is not a "
                                "foothold on a low-value account but administrative control "
                                "of the instance. This is a network-reachable, "
                                "unauthenticated-to-authenticated jump that requires only "
                                "the SID (already disclosed by the listener) and a public "
                                "credential list."),
                            cwe="CWE-1392: Use of Default Credentials",
                            cvss_score=9.8,
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            steps=[
                                f"Enumerate a valid SID/service name: `nmap -p {svc.port} --script oracle-sid-brute {svc.ip}`.",
                                f"Attempt the default account non-interactively (the `-L` flag makes sqlplus fail fast instead of re-prompting): `sqlplus -L {user}/{pw}@//{svc.ip}:{svc.port}/{sid}`.",
                                "Observe a `Connected to: Oracle Database ...` banner and no `ORA-01017: invalid username/password` error, which confirms the default credential is live.",
                                "Distinguish a locked-but-default account from an open one: `ORA-28000` (account locked) or `ORA-28001` (password expired) means the pair is still set but currently unusable, whereas a clean connect proves active default access.",
                                f"For the SYS account, note that privileged login uses `sqlplus -L {user}/{pw}@//{svc.ip}:{svc.port}/{sid} as sysdba`; if accepted it grants the highest database authority.",
                                "Gauge privilege read-only, without altering data, by listing the account's granted roles (`SELECT * FROM SESSION_ROLES;`) rather than running any INSERT/UPDATE/DDL; record the finding and stop.",
                            ],
                            impact=(
                                "A working default login gives the attacker authenticated "
                                "access to read and modify every object the account can "
                                "reach: for a low-privilege account that may already include "
                                "sensitive application tables, and for SYS, SYSTEM, or any "
                                "DBA-roled account it is complete control of the database, "
                                "including reading all schemas, dumping password hashes from "
                                "`SYS.USER$`, and creating or altering accounts. Oracle's "
                                "tight coupling between the database and the host means DBA "
                                "access routinely escalates to operating-system command "
                                "execution (via `DBMS_SCHEDULER`, Java stored procedures, "
                                "`UTL_FILE`, or PL/SQL external procedures), turning database "
                                "compromise into full server compromise. From there the "
                                "attacker can pivot using credentials and connection strings "
                                "stored on the host and reach other databases that share the "
                                "same default passwords, a near-universal pattern across "
                                "Oracle estates. Because the credential is a published "
                                "default and the listener already disclosed the SID, this "
                                "entire chain is reachable by any unauthenticated attacker "
                                "with network access to the listener and needs no social "
                                "engineering or prior compromise."),
                            remediation=(
                                "Immediately change the password for every account flagged "
                                "here and audit the full set of Oracle default accounts, then "
                                "lock and expire any that are not required "
                                "(`ALTER USER SCOTT ACCOUNT LOCK PASSWORD EXPIRE;` and the "
                                "equivalent for SYS, SYSTEM, DBSNMP, OUTLN, MDSYS, CTXSYS and "
                                "the rest). Run Oracle's own detection: the "
                                "`DBA_USERS_WITH_DEFPWD` view lists accounts still using a "
                                "known default password, and everything it returns must be "
                                "remediated. Enforce strong authentication going forward with "
                                "a password profile that sets `FAILED_LOGIN_ATTEMPTS` "
                                "(account lockout), `PASSWORD_LIFE_TIME`, and "
                                "`PASSWORD_VERIFY_FUNCTION` (complexity), assigned as the "
                                "DEFAULT profile so new accounts inherit it. Restrict listener "
                                "reachability with `TCP.VALIDNODE_CHECKING=YES`/"
                                "`TCP.INVITED_NODES` and a host firewall, and enable "
                                "failed-login auditing (a unified audit policy on the LOGON "
                                "action) so future guessing attempts are logged and alerted."),
                            evidence=self.grab(r.out, "Connected to:") or "Connected to: Oracle",
                            references=[
                                "https://cwe.mitre.org/data/definitions/1392.html",
                                "https://docs.oracle.com/en/database/oracle/oracle-database/",
                                "https://docs.oracle.com/en/database/oracle/oracle-database/19/dbseg/keeping-your-oracle-database-secure.html",
                            ],
                        )]
        finally:
            if script and os.path.exists(script):
                try:
                    os.unlink(script)
                except OSError:
                    pass
        return []
