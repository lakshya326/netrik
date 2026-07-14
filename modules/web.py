"""HTTP/HTTPS (80, 443, 8000, 8080, 8443, 8888, 9000) and WinRM (5985, 5986) light checks.

Deep web-application testing is deliberately out of scope for a network sweep;
these modules surface exposure and flag hosts to hand to the dedicated
web/API testing workflow. Content discovery (ffuf/feroxbuster via
`core.webfuzz.dirfuzz`) is a bounded, rate-limited exception that surfaces
sensitive files/endpoints worth escalating.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from core.webfuzz import dirfuzz
from modules.base import BaseModule


class HTTPModule(BaseModule):
    name = "http"
    ports = [80, 443, 8000, 8080, 8443, 8888, 9000]
    proto = "tcp"
    service_hints = ["http", "https", "http-proxy", "http-alt"]

    # Ports that speak TLS directly.
    HTTPS_PORTS = (443, 8443, 9443)

    NSE = ("http-title,http-server-header,http-headers,http-methods,http-auth,"
           "ssl-cert,http-git,http-webdav-scan,http-enum")

    # Content-discovery: paths worth reporting, and the subset that implies
    # secrets/source/backups (bumps severity to High).
    _SENSITIVE = re.compile(
        r"(^|/)(admin|administrator|adminer|manager|console|actuator|"
        r"swagger|api-docs|openapi|phpinfo|server-status|server-info|"
        r"\.env|\.git|\.svn|\.hg|\.htpasswd|\.htaccess|\.aws|\.ssh|"
        r"backup|backups|dump|dumps|db|database|sqldump|"
        r"config|configuration|settings|secret|secrets|credential|credentials|"
        r"wp-admin|wp-config|id_rsa)"
        r"|\.(bak|old|orig|save|swp|sql|db|zip|tar|gz|tgz|7z|rar|log|pem|key|p12|pfx)(\?|$)",
        re.I)
    _SECRETS = re.compile(
        r"(\.env|\.git|\.svn|\.hg|\.htpasswd|\.aws|\.ssh|id_rsa|wp-config|"
        r"backup|backups|dump|dumps|sqldump|secret|secrets|credential|credentials)"
        r"|\.(bak|old|orig|save|swp|sql|db|zip|tar|gz|tgz|7z|rar|pem|key|p12|pfx)(\?|$)",
        re.I)
    _INTERESTING_STATUS = {200, 401, 403}

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; HTTP checks skipped")
            return findings

        scheme = "https" if svc.port in self.HTTPS_PORTS else "http"
        base_url = f"{scheme}://{svc.ip}:{svc.port}"

        out = self.nmap(svc, scripts=self.NSE,
                        script_args="http.useragent=NetPentestSweep").out

        title = ""
        m = re.search(r"http-title:\s*(.+)", out)
        if m:
            title = m.group(1).strip()
        server = ""
        ms = re.search(r"Server:\s*(.+)", out)
        if ms:
            server = ms.group(1).strip()

        # Dangerous HTTP methods
        if re.search(r"http-methods.*(PUT|DELETE|TRACE)\b", out, re.S):
            risky = ", ".join(sorted(set(re.findall(r"\b(PUT|DELETE|TRACE|CONNECT)\b",
                                                    self.grab(out, "http-methods", 300)))))
            if risky:
                findings.append(self.finding(
                    svc,
                    title="Risky HTTP Methods Enabled",
                    description=(f"The server's OPTIONS response advertises HTTP verbs beyond the "
                                 f"safe GET/HEAD/POST set: {risky}. These methods are defined in "
                                 "RFC 7231 and the HTTP/WebDAV extensions, and application code "
                                 "rarely expects them, so the authorization and input-validation "
                                 "checks that guard normal requests are frequently absent on the "
                                 "method handlers. PUT writes a request body to a server path and "
                                 "DELETE removes a resource, so where the origin server or a "
                                 "fronting module (Apache mod_dav, IIS WebDAV, a permissive "
                                 "Tomcat/JBoss default servlet) honours them unauthenticated, an "
                                 "attacker can upload a webshell or delete content directly over "
                                 "HTTP. TRACE reflects the exact request — including cookies and "
                                 "Authorization headers — back in the response body, enabling "
                                 "Cross-Site Tracing (XST) to read HttpOnly cookies via a scripting "
                                 "vector, while CONNECT can turn the host into an open proxy for "
                                 "pivoting. That these verbs are enabled at all indicates the server "
                                 "is running with default method handlers rather than an explicit "
                                 "allow-list, so other method-level hardening is likely absent too."),
                    cwe="CWE-650: Trusting HTTP Permission Methods on the Server Side",
                    cvss_score=5.3,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    steps=[f"Run `nmap -p {svc.port} --script http-methods {svc.ip}` and note the "
                           "verbs the script flags (PUT, DELETE, TRACE, CONNECT).",
                           f"Enumerate the advertised set directly with `curl -i -X OPTIONS "
                           f"{base_url}/` and read the `Allow` response header, which lists exactly "
                           "which methods the server will service on this path.",
                           f"Prove TRACE is reflective with `curl -i -X TRACE {base_url}/`; a "
                           "`200 OK` whose body echoes your request line and headers back confirms "
                           "Cross-Site Tracing is possible (this is read-only and changes nothing).",
                           f"Gauge whether write verbs are actually honoured by sending "
                           f"`curl -i -X OPTIONS {base_url}/uploads/` against writable-looking "
                           "paths and comparing the `Allow` header — a `405 Method Not Allowed` or "
                           "`403` on PUT/DELETE means they are rejected, whereas a `200` still "
                           "advertising PUT indicates the handler is live.",
                           f"Repeat the OPTIONS probe across several directories (`curl -i "
                           f"-X OPTIONS {base_url}/admin/`) to map how widely the risky methods are "
                           "enabled, since some servers expose them only under specific virtual "
                           "directories.",
                           "Do not send a real PUT or DELETE payload against production content; "
                           "the OPTIONS/`Allow` evidence above already proves the misconfiguration."],
                    impact="Where PUT is honoured without authentication, an attacker uploads a "
                           "server-executable file (.jsp/.aspx/.php) into a web-served directory and "
                           "requests it to gain remote code execution, converting a network-reachable "
                           "web port into full host compromise. DELETE allows destruction or "
                           "defacement of content and, on some frameworks, removal of "
                           "security-relevant files. TRACE-driven Cross-Site Tracing lets an "
                           "attacker read HttpOnly session cookies through an XSS or malicious-script "
                           "vector, defeating the primary defence for session tokens and enabling "
                           "account takeover, while CONNECT can relay traffic through the host to "
                           "reach otherwise unroutable internal systems. Even read-only, the presence "
                           "of these verbs signals weak method-level authorization that typically "
                           "extends to other endpoints.",
                    remediation="Configure the web server and every application/proxy tier with an "
                                "explicit method allow-list that permits only GET, HEAD, and POST "
                                "(plus OPTIONS where CORS requires it) and returns 405 for "
                                "everything else. On Apache disable TRACE with `TraceEnable off` and "
                                "restrict verbs with `<LimitExcept GET POST HEAD>`; on nginx use "
                                "`if ($request_method !~ ^(GET|HEAD|POST)$) { return 405; }`; on IIS "
                                "remove the WebDAV module and use Request Filtering to deny "
                                "PUT/DELETE/TRACE; on Tomcat set `readonly=true` on the default "
                                "servlet. Where WebDAV write access is genuinely required, scope it "
                                "to an authenticated location, disable server-side script execution "
                                "in the upload directory, and firewall it to trusted networks. Log "
                                "and alert on PUT, DELETE, and TRACE requests in the access logs, "
                                "since these should be rare in legitimate traffic.",
                    evidence=self.grab(out, "http-methods", 400),
                    references=["https://cwe.mitre.org/data/definitions/650.html",
                                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"],
                ))

        # WebDAV enabled (http-webdav-scan): PROPFIND/PROPPATCH is the definitive verb.
        webdav = self.grab(out, "http-webdav-scan", 600)
        if webdav and re.search(r"\b(PROPFIND|PROPPATCH|MKCOL|LOCK|UNLOCK)\b", webdav, re.I):
            findings.append(self.finding(
                svc,
                title="WebDAV Enabled",
                description=("WebDAV (Web Distributed Authoring and Versioning, RFC 4918) is an "
                             "HTTP extension that turns a web server into a remotely writable "
                             "filesystem, and this server advertises its verbs — PROPFIND/PROPPATCH "
                             "for property and directory enumeration, MKCOL to create collections, "
                             "and LOCK/UNLOCK for write coordination. It is implemented by modules "
                             "such as Apache mod_dav, IIS WebDAV Publishing, and various application "
                             "servers, and its authorization is configured separately from the "
                             "normal site, which is a frequent source of misconfiguration where the "
                             "DAV endpoint is left anonymous or protected only by a shared/default "
                             "credential. PROPFIND with a Depth header returns a recursive XML "
                             "listing of every file and directory under the requested path, "
                             "disclosing structure, hidden files, and backups regardless of any "
                             "index document. Where the write verbs (PUT, MKCOL, COPY, MOVE, DELETE) "
                             "are also permitted, an attacker can create directories and upload "
                             "files directly, and if the target directory allows server-side "
                             "execution an uploaded .asp/.aspx/.php/.jsp file becomes a webshell and "
                             "yields remote code execution. WebDAV-enabled IIS and Apache installs "
                             "have historically been a reliable initial-access vector precisely "
                             "because the write path bypasses application-layer controls."),
                cwe="CWE-650: Trusting HTTP Permission Methods on the Server Side",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Run `nmap -p {svc.port} --script http-webdav-scan {svc.ip}` and note the "
                    "WebDAV verbs and any DAV-compliance class the script reports.",
                    f"Confirm the extension is live with `curl -i -X OPTIONS {base_url}/` and read "
                    "the `DAV:` header (its presence identifies WebDAV) plus the `Allow` header to "
                    "see which verbs are exposed.",
                    f"Enumerate contents non-destructively with a read-only PROPFIND: "
                    f"`curl -i -X PROPFIND -H 'Depth: 1' {base_url}/` and observe a `207 "
                    "Multi-Status` XML body listing child resources — this proves directory "
                    "enumeration without modifying anything.",
                    f"Map deeper by pointing PROPFIND at candidate directories, e.g. "
                    f"`curl -s -X PROPFIND -H 'Depth: 1' {base_url}/uploads/`, to gauge how much of "
                    "the tree is readable.",
                    "Determine whether writes are permitted by checking the `Allow` header for "
                    "PUT/MKCOL/DELETE and the status code returned to OPTIONS on a writable-looking "
                    "path — a `405`/`403` indicates writes are blocked.",
                    "Do not perform an actual PUT or MKCOL upload against the server; the `DAV:` "
                    "header and the 207 listing already establish the exposure.",
                ],
                impact="At minimum, PROPFIND enumeration hands an attacker a complete map of the "
                       "web root — configuration files, backups, source, and credentials that were "
                       "never linked — which seeds every follow-on attack. Where write verbs are "
                       "unauthenticated or guarded only by weak/default credentials, the attacker "
                       "uploads a webshell into an execution-enabled directory and gains remote code "
                       "execution, converting a single exposed HTTP port into full compromise of the "
                       "host and a foothold on the internal network. From that foothold the same host "
                       "commonly yields cached domain credentials, service-account tokens, or "
                       "connectivity to backend systems, enabling lateral movement. Content can also "
                       "be tampered with or deleted, allowing defacement or supply-chain-style "
                       "modification of served files.",
                remediation="Disable WebDAV wherever it is not an explicit business requirement — "
                            "`a2dismod dav dav_fs` on Apache, uninstall the WebDAV Publishing role "
                            "on IIS, and unmap the DAV servlet on application servers. Where it is "
                            "required, place it behind authentication (prefer per-user auth over a "
                            "shared account), restrict it to trusted management networks via "
                            "firewall, and disable the write verbs (PUT, DELETE, MKCOL, COPY, MOVE) "
                            "unless authoring genuinely needs them. Ensure any WebDAV-writable "
                            "directory has server-side script execution disabled (e.g. "
                            "`php_admin_flag engine off`, removed handler mappings, IIS handler "
                            "mappings cleared) so an uploaded file can never execute. Log and alert "
                            "on WebDAV method usage and verify that an anonymous PROPFIND against the "
                            "site returns 401/403 rather than a 207 listing.",
                evidence=webdav,
                references=[
                    "https://cwe.mitre.org/data/definitions/650.html",
                    "https://nmap.org/nsedoc/scripts/http-webdav-scan.html",
                ],
            ))

        # Directory listing enabled (http-enum / autoindex "Index of /").
        if re.search(r"Index of /", out) or re.search(
                r"http-enum.*(directory listing|Potentially interesting folder)", out, re.I | re.S):
            findings.append(self.finding(
                svc,
                title="Directory Listing Enabled",
                description=("The web server is configured to auto-generate an HTML index (the "
                             "classic \"Index of /\" page) for any directory that lacks a default "
                             "document such as index.html. This behaviour comes from Apache's "
                             "mod_autoindex `Options +Indexes`, nginx `autoindex on`, or IIS "
                             "Directory Browsing, and was designed as a convenience for file shares "
                             "— but on an application server it exposes the raw contents of the "
                             "filesystem tree to anyone. Because the listing walks the actual "
                             "directory, it reveals files that are present on disk but were never "
                             "linked from the application: editor swap files, `.bak`/`.old` copies, "
                             "database dumps, archives, source, and configuration. An attacker uses "
                             "these pages to inventory the site far faster and more completely than "
                             "blind content discovery, then downloads whatever sensitive artefacts "
                             "are exposed. Directory listing frequently converts a low-value web "
                             "port into credential or source-code disclosure purely through "
                             "misconfiguration."),
                cwe="CWE-548: Exposure of Information Through Directory Listing",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Run `nmap -p {svc.port} --script http-enum {svc.ip}` and note any directories "
                    "the script flags as browsable.",
                    f"Confirm directly with `curl -s {base_url}/` (or the flagged path) and observe "
                    "an \"Index of /\" page whose HTML lists filenames, sizes, and modification "
                    "dates — the mod_autoindex/autoindex signature.",
                    f"Gauge blast radius by grepping the listing for sensitive extensions: "
                    f"`curl -s {base_url}/ | grep -iE '\\.(bak|old|sql|zip|tar|gz|env|git|config|log)'`.",
                    f"Follow subdirectory links (e.g. `curl -s {base_url}/backup/`) to confirm the "
                    "listing is recursive and to enumerate deeper folders.",
                    f"Retrieve one benign listed file with `curl -sI {base_url}/<file>` and confirm "
                    "a `200 OK`, proving the exposed files are actually downloadable and not merely "
                    "named.",
                    "Record which directories/vhosts are affected so remediation can target the "
                    "specific locations rather than the whole server.",
                ],
                impact="Directory listing hands an attacker a precise, complete file inventory, "
                       "eliminating the guesswork of content discovery and immediately surfacing "
                       "artefacts the developers forgot were on disk. The realistic chain is "
                       "disclosure of a backup archive, `.sql` dump, or configuration file "
                       "containing database credentials, API keys, or full application source, "
                       "which then grants authenticated access to the application, the database, or "
                       "connected services. Exposed source also reveals hidden endpoints and logic "
                       "flaws that accelerate deeper exploitation. On an internal network, one "
                       "browsable directory of scripts or backups is frequently the pivot from web "
                       "recon to credentialed lateral movement.",
                remediation="Turn off automatic indexing at the server: Apache `Options -Indexes` "
                            "(and remove `mod_autoindex`), nginx `autoindex off;`, IIS uncheck "
                            "Directory Browsing. Ensure every served directory either contains a "
                            "default document or returns `403`/`404` rather than a listing, and "
                            "prefer a global default-deny with indexing enabled only where "
                            "explicitly intended. Independently, remove the artefacts that make "
                            "listing dangerous — backups, `.sql`/`.zip`/`.tar` archives, swap files, "
                            "and VCS metadata should not live under the web root at all. Add a "
                            "CI/deploy check that fails if directory browsing is enabled or if "
                            "disallowed file types are present in web-served paths.",
                evidence=(self.grab(out, "Index of /", 300) or self.grab(out, "http-enum", 400)),
                references=[
                    "https://cwe.mitre.org/data/definitions/548.html",
                    "https://nmap.org/nsedoc/scripts/http-enum.html",
                ],
            ))

        # Missing HTTP security headers (from http-headers) — only when headers came back.
        headers_seen = ("http-headers" in out.lower()
                        or bool(re.search(r"^\s*\|?\s*(Server|Date|Content-Type):", out, re.I | re.M)))
        if headers_seen:
            missing = [h for h in ("Strict-Transport-Security", "X-Frame-Options",
                                   "Content-Security-Policy") if h.lower() not in out.lower()]
            if missing:
                findings.append(self.finding(
                    svc,
                    title="Missing HTTP Security Headers",
                    description=("The server returns application responses without one or more of "
                                 "the browser-enforced security headers that harden the client "
                                 f"against common web attacks: {', '.join(missing)}. These headers "
                                 "are instructions to the browser, so their absence is not a "
                                 "vulnerability by itself — it removes a layer of defence that would "
                                 "otherwise blunt an attacker's exploit. Strict-Transport-Security "
                                 "(HSTS) tells the browser to speak only HTTPS to the host; without "
                                 "it a man-in-the-middle on the internal LAN can strip TLS and "
                                 "downgrade the victim to cleartext HTTP to harvest session cookies "
                                 "and credentials. X-Frame-Options (or a CSP `frame-ancestors` "
                                 "directive) stops the page being embedded in an attacker's iframe; "
                                 "without it the application is exposed to clickjacking that tricks "
                                 "authenticated users into performing actions. Content-Security-Policy "
                                 "constrains which scripts and resources the browser will load; "
                                 "without it any cross-site-scripting flaw executes with no "
                                 "containment and data injection has free rein, so the missing "
                                 "headers act as force-multipliers that make application-layer flaws "
                                 "materially easier to exploit."),
                    cwe="CWE-693: Protection Mechanism Failure",
                    cvss_score=3.1,
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                    steps=[
                        f"Run `nmap -p {svc.port} --script http-headers {svc.ip}` to capture the "
                        "response headers the server sends.",
                        f"Confirm directly with `curl -sI {base_url}/` and inspect the full set of "
                        "response headers returned.",
                        f"Verify the specific gaps by grepping for each: `curl -sI {base_url}/ | "
                        "grep -iE 'strict-transport-security|x-frame-options|content-security-policy'` "
                        "— the missing ones produce no output.",
                        f"Observe that the following headers are absent from the response: "
                        f"{', '.join(missing)}.",
                        f"Repeat against a representative application path, e.g. `curl -sI "
                        f"{base_url}/login`, to confirm the headers are missing site-wide rather "
                        "than only on `/`.",
                        "For HSTS specifically, note whether the site is served over HTTPS at all — "
                        "the header is only effective, and only relevant, on TLS endpoints.",
                    ],
                    impact="On an internal switched network an attacker positioned via ARP or "
                           "LLMNR/NBT-NS spoofing can exploit the missing HSTS to strip TLS and "
                           "capture session cookies and credentials in transit, leading directly to "
                           "account takeover. Missing X-Frame-Options exposes users to clickjacking "
                           "that silently drives privileged actions within an authenticated session. "
                           "Missing Content-Security-Policy means any reflected or stored XSS in the "
                           "application runs unconstrained — able to exfiltrate tokens, rewrite the "
                           "page, or act as the victim — where a policy would have blocked the "
                           "injected script. None of these is a standalone breach, but together they "
                           "lower the cost and raise the reliability of the attacks that do cause "
                           "compromise.",
                    remediation="Emit the missing headers at the server or reverse-proxy so they "
                                "apply to every response: `Strict-Transport-Security: "
                                "max-age=31536000; includeSubDomains` (HTTPS only, and preload once "
                                "validated), `X-Frame-Options: DENY` or a "
                                "`Content-Security-Policy: frame-ancestors 'none'` directive, and a "
                                "tailored `Content-Security-Policy` that whitelists only the required "
                                "script/style/connect sources rather than using `unsafe-inline`. "
                                "Roll CSP out in `Content-Security-Policy-Report-Only` mode first to "
                                "tune it without breaking the app, then enforce, and add the "
                                "companion headers `X-Content-Type-Options: nosniff`, "
                                "`Referrer-Policy`, and `Permissions-Policy` in the same place. Bake "
                                "a header check into CI or external monitoring so regressions are "
                                "caught, and verify with a scanner such as the Mozilla Observatory or "
                                "`testssl.sh`.",
                    evidence=(self.grab(out, "http-headers", 500)
                              or "Missing: " + ", ".join(missing)),
                    references=[
                        "https://cwe.mitre.org/data/definitions/693.html",
                        "https://owasp.org/www-project-secure-headers/",
                    ],
                ))

        # Exposed .git
        if re.search(r"http-git.*Git repository found", out, re.I):
            findings.append(self.finding(
                svc,
                title="Exposed .git Repository",
                description=("The web server exposes the application's `.git` version-control "
                             "directory, meaning the repository metadata deployed alongside the code "
                             "is reachable over HTTP. Git stores the entire project inside `.git` — "
                             "`HEAD`, `config`, the `index`, and the packed and loose objects under "
                             "`objects/` plus the ref logs — so an attacker who can read these files "
                             "needs no directory listing; the object names are derived "
                             "deterministically and can be walked programmatically. Tools such as "
                             "git-dumper, GitTools, or a simple loop over `.git/objects/` "
                             "reconstruct the full working tree and, crucially, the complete commit "
                             "history. That history routinely contains material later removed from "
                             "the current code — hard-coded database passwords, API keys, private "
                             "keys, internal hostnames, and past vulnerable code — because deleting "
                             "a secret from the latest commit does not remove it from earlier "
                             "objects. The exposure typically stems from `git clone`-ing straight "
                             "into the web root, or copying the working tree during deployment "
                             "without excluding `.git`."),
                cwe="CWE-538: Insertion of Sensitive Information into Externally-Accessible File",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                steps=[f"Run `nmap -p {svc.port} --script http-git {svc.ip}` and note the reported "
                       "Git repository and any extracted metadata.",
                       f"Confirm the directory is served with `curl -s {base_url}/.git/HEAD` — a "
                       "response of `ref: refs/heads/main` (or similar) proves `.git` is readable "
                       "rather than returning 403/404.",
                       f"Verify the config and index are fetchable too: `curl -s "
                       f"{base_url}/.git/config` (may reveal the origin remote URL, sometimes with "
                       f"embedded credentials) and `curl -sI {base_url}/.git/index`.",
                       f"Reconstruct the repository non-destructively into a local scratch directory "
                       f"with `git-dumper {base_url}/.git ./loot-git` to obtain the source and full "
                       "history for review.",
                       "Search the recovered history for secrets, e.g. `git -C ./loot-git log -p | "
                       "grep -iE 'password|secret|api[_-]?key|BEGIN .*PRIVATE KEY'`, to gauge "
                       "exactly what has leaked.",
                       "Do not push to or alter the remote; all analysis is performed against the "
                       "local copy pulled over HTTP."],
                impact="Recovering the repository discloses the complete application source, letting "
                       "an attacker read authentication and authorization logic, find hidden "
                       "endpoints, and identify exploitable flaws for a precise follow-on attack. "
                       "More damagingly, the commit history almost always yields live secrets — "
                       "database and service credentials, cloud API keys, signing/private keys, and "
                       "internal URLs — that grant direct authenticated access to the application, "
                       "its database, or connected internal systems with no further exploitation. On "
                       "an internal engagement, keys recovered here frequently unlock lateral "
                       "movement because the same credentials are reused across services. Even "
                       "absent secrets, full source access removes the target's black-box protection "
                       "and turns every other test into a white-box one.",
                remediation="Remove the `.git` directory from all web-served locations — deploy "
                            "build artefacts rather than a working clone, or use `git archive`/CI "
                            "export so version-control metadata never reaches the web root. As "
                            "defence-in-depth, block VCS and dotfile paths at the server (Apache "
                            "`RedirectMatch 404 /\\.git`, nginx "
                            "`location ~ /\\.(git|svn|hg) { deny all; return 404; }`, IIS Request "
                            "Filtering hidden segments) so a stray `.git` cannot be read even if "
                            "present. Treat every secret that ever appeared in the history as "
                            "compromised and rotate it — database passwords, API keys, and private "
                            "keys — since deleting the directory does not undo the disclosure. Add a "
                            "deployment/CI guard that fails if `.git`, `.svn`, or `.env` is present "
                            "under the document root.",
                evidence=self.grab(out, "http-git", 400),
                references=["https://cwe.mitre.org/data/definitions/538.html"],
            ))

        # Content discovery (bounded, rate-limited ffuf/feroxbuster).
        if self.cfg("dirfuzz", True):
            if not (self.have("ffuf") or self.have("feroxbuster")):
                self.note(svc, "ffuf/feroxbuster not installed; content discovery skipped")
            else:
                entries = dirfuzz(self.ctx, base_url)
                hits = [e for e in entries
                        if e.get("status") in self._INTERESTING_STATUS
                        and self._SENSITIVE.search(e.get("path", "") or "")]
                if hits:
                    high = any(self._SECRETS.search(h.get("path", "") or "") for h in hits)
                    lines = [f"[{h.get('status')}] {h.get('path')}" for h in hits[:30]]
                    evidence = "\n".join(lines)
                    if len(hits) > 30:
                        evidence += f"\n... (+{len(hits) - 30} more paths)"
                    findings.append(self.finding(
                        svc,
                        title="Sensitive Content/Endpoints Discovered via Content Discovery",
                        description=(
                            "Rate-limited content discovery (ffuf/feroxbuster) against this host "
                            "returned HTTP 200/401/403 for paths that match a sensitive-name "
                            "pattern — administrative consoles, framework management and monitoring "
                            "endpoints (Spring Boot Actuator, phpinfo, server-status), "
                            "version-control or configuration files, and backup/archive artefacts. "
                            "These resources exist on the server but are not linked from the "
                            "application, so they represent unintended exposure that normal browsing "
                            "would never reveal. A 200 means the resource is directly readable; a "
                            "401/403 confirms it exists and is merely gated, which still leaks its "
                            "presence and is often bypassable. "
                            + ("Several of the hits point at secrets, source-control "
                               "(`.git`/`.env`), database dumps, or backup/archive files, which very "
                               "commonly contain plaintext credentials, API keys, and full "
                               "application source — turning this from surface enumeration into "
                               "direct credential and code disclosure." if high else
                               "The hits are administrative and framework endpoints that widen the "
                               "attack surface and may expose privileged functionality or internal "
                               "information; their real risk depends on whether authentication is "
                               "enforced and how well each is hardened.")),
                        cwe="CWE-538: Insertion of Sensitive Information into Externally-Accessible File",
                        cvss_score=7.5 if high else 5.3,
                        cvss_vector=("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" if high
                                     else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                        steps=[
                            f"Reproduce the discovery within the rate limit: "
                            f"`ffuf -u {base_url}/FUZZ -w <wordlist> -mc 200,401,403 -rate 60` and "
                            "compare the hits to the evidence below.",
                            "Review each discovered path in the evidence and triage it by name — "
                            "admin/console, actuator/monitoring, VCS/config, or backup/archive.",
                            f"Request each candidate manually and read the full response: "
                            f"`curl -i {base_url}/<path>`, noting the status code, `Content-Type`, "
                            "and whether an authentication challenge is returned.",
                            f"For paths that returned 401/403, test for trivial gating bypasses "
                            "before concluding they are safe (a trailing slash, path-case change, or "
                            f"an `X-Forwarded-For`/`X-Original-URL` header) and re-check with "
                            f"`curl -i {base_url}/<path>`.",
                            ("For `.git`/`.env`/backup/archive hits, retrieve the file to a local "
                             "scratch copy and inspect it for source code and secrets, then treat "
                             "any credential or key found as compromised and rotate it."
                             if high else
                             "For admin/actuator/swagger hits, open the endpoint and enumerate the "
                             "functionality it offers, and confirm whether it demands authentication "
                             "or is reachable anonymously."),
                        ],
                        impact=(
                            "Retrieving an exposed `.env`, `.git`, database dump, or backup "
                            "typically yields plaintext database and service credentials, API keys, "
                            "and full application source, granting an attacker direct authenticated "
                            "access to the application and its data with no further exploitation. "
                            "Because operators reuse credentials, keys harvested here frequently "
                            "unlock other internal systems, turning a single web finding into "
                            "lateral movement, so this is a realistic path from anonymous web recon "
                            "to full application compromise." if high else
                            "Reachable administrative consoles and framework management endpoints "
                            "(Actuator, server-status, phpinfo) expand the attack surface and "
                            "commonly leak internal configuration, environment variables, dependency "
                            "versions, and stack details that let an attacker tailor an exploit. "
                            "Where any of these is unauthenticated the impact escalates immediately "
                            "— Actuator can expose heap dumps and env-bound secrets or trigger "
                            "restart/shutdown, and an open admin console can lead to takeover of the "
                            "application."),
                        remediation=(
                            "Remove sensitive artefacts — backups, archives, `.git`/`.svn`/`.env`, "
                            "and database dumps — from every web-served directory, and block "
                            "dotfiles and known-sensitive paths at the server with a default-deny "
                            "rule. Put administrative, management, and monitoring endpoints behind "
                            "authentication and restrict them to trusted networks; for Spring Boot "
                            "set `management.endpoints.web.exposure.include` to the minimum, secure "
                            "`/actuator` with Spring Security, and never expose "
                            "`env`/`heapdump`/`shutdown` in production. Disable framework debug and "
                            "info endpoints (`phpinfo`, `server-status`/`server-info`, "
                            "Swagger/OpenAPI UIs) outside development, and return 404 rather than 403 "
                            "so existence is not confirmed. Rotate every secret reachable through the "
                            "exposed files, and add a CI/deploy check plus a periodic authenticated "
                            "content-discovery scan to catch regressions."),
                        evidence=evidence,
                        references=[
                            "https://cwe.mitre.org/data/definitions/538.html",
                            "https://owasp.org/www-project-web-security-testing-guide/",
                        ],
                    ))

        # Informational: flag the web surface for deeper testing.
        findings.append(self.finding(
            svc,
            title="Web Service Exposed — Hand Off to Web/API Application Testing",
            description=(f"An HTTP(S) service is exposed on this host (page title: "
                         f"'{title or 'n/a'}', Server banner: '{server or 'n/a'}'), and this network "
                         "sweep intentionally performs only light service-level checks rather than a "
                         "full application assessment. Web applications are where the "
                         "highest-impact vulnerabilities usually live — injection "
                         "(SQLi/NoSQLi/command/SSTI), authentication and session weaknesses, broken "
                         "access control and IDOR, SSRF, insecure deserialization, and "
                         "business-logic flaws — none of which a port-and-script scan can reliably "
                         "find. Fingerprinting the title and server banner only identifies the "
                         "technology stack; it does not exercise the request/response logic where "
                         "those flaws reside. This endpoint should therefore be routed through the "
                         "dedicated web and API penetration-testing workflow (OWASP Top 10 2021 and "
                         "the Web Security Testing Guide), driven through an intercepting proxy such "
                         "as Burp Suite in both unauthenticated and authenticated roles. Treating it "
                         "as a handoff ensures the application layer is covered by the right "
                         "methodology rather than being implicitly signed off by the network scan."),
            cwe="CWE-1059: Insufficient Technical Documentation (coverage note)",
            cvss_score=0.0,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
            steps=[f"Browse to `{base_url}/` and capture the technology stack (Server header, "
                   "framework cookies, page structure) to seed the assessment.",
                   f"Route the application through an intercepting proxy — configure Burp Suite and "
                   f"load `{base_url}/` through it — and walk the site to populate the target map.",
                   "Run the web and API penetration-testing methodology (OWASP WSTG) against every "
                   "discovered endpoint and parameter in both unauthenticated and authenticated "
                   "roles.",
                   "Enumerate hidden content and parameters with ffuf/feroxbuster and Burp's Param "
                   "Miner within the agreed rate limit, feeding new paths back into testing.",
                   "Prioritise injection, authentication/session, and access-control (IDOR/BOLA) "
                   "test cases, since these carry the highest business impact."],
            impact="Web applications routinely carry the most severe vulnerabilities on an internal "
                   "network — SQL injection into the backend database, authentication bypass, and "
                   "broken access control that exposes other users' data — any of which can lead to "
                   "data breach or full server compromise. Those classes are out of scope for this "
                   "network sweep by design, so without an explicit handoff they would go untested "
                   "and a critical exposure could be missed. Flagging the endpoint here ensures it "
                   "is carried into the application-testing phase rather than falling through the "
                   "gap between the network and web assessments. The realistic risk is not this "
                   "finding itself but the untested application behind it.",
            remediation="Schedule a dedicated web-application and API assessment of this endpoint "
                        "using the OWASP Testing Guide and ASVS, covering the OWASP Top 10 and "
                        "business-logic flaws in both unauthenticated and authenticated contexts. "
                        "Ensure it is driven through an intercepting proxy with full endpoint and "
                        "parameter discovery, and that any in-scope authentication roles are "
                        "exercised against one another for access-control testing. Independently, "
                        "confirm the exposed service genuinely needs to be reachable from its "
                        "current network segment and firewall it to the minimum required audience. "
                        "Feed the application findings back into the same report so the host's "
                        "overall risk reflects both the network and application layers.",
            evidence=(self.grab(out, "http-title", 300) + "\n" + self.grab(out, "Server", 120)).strip(),
            references=["https://owasp.org/www-project-web-security-testing-guide/"],
        ))
        return findings


class WinRMModule(BaseModule):
    name = "winrm"
    ports = [5985, 5986]
    proto = "tcp"
    service_hints = ["wsman", "winrm"]

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        scheme = "https" if svc.port == 5986 else "http"
        out = ""
        if self.have("nmap"):
            out = self.nmap(svc, scripts="http-title,http-auth,http-ntlm-info",
                            sv=True).out
        findings.append(self.finding(
            svc,
            title="WinRM Remote Management Service Exposed",
            description=(f"Windows Remote Management (WinRM, Microsoft's implementation of "
                         f"WS-Management) is listening on this host over {scheme}, on the standard "
                         "5985 (HTTP) / 5986 (HTTPS) SOAP-over-HTTP transport. WinRM is the engine "
                         "behind PowerShell Remoting and is designed to execute commands and scripts "
                         "remotely for authenticated users, which makes it one of the most valuable "
                         "lateral-movement and remote-execution channels on a Windows network. "
                         "Access is authenticated (typically Negotiate/Kerberos or NTLM, sometimes "
                         "Basic), so the listener is not itself a vulnerability — the risk is that "
                         "any valid credential turns it into an interactive foothold, and the 5985 "
                         "HTTP transport carries the SOAP payload without TLS. With a single valid "
                         "domain or local credential an attacker uses a client such as evil-winrm or "
                         "`Enter-PSSession` to obtain a full interactive PowerShell session in the "
                         "user's context, and because WinRM honours domain credentials a password "
                         "recovered from spraying, NTLM relay, or a credential dump frequently "
                         "unlocks command execution here — administrative credentials yielding "
                         "execution as SYSTEM. Exposure of this listener to broad or untrusted "
                         "network segments therefore dramatically increases the blast radius of any "
                         "credential compromise."),
            cwe="CWE-284: Improper Access Control",
            cvss_score=5.3,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            steps=[
                f"Confirm the listener with `nmap -p {svc.port} -sV --script http-ntlm-info "
                f"{svc.ip}`; a WSMan/WinRM service (and, on 5985, an unencrypted HTTP transport) "
                "confirms the exposure, and http-ntlm-info also leaks the AD domain and hostname.",
                f"Enumerate the accepted authentication mechanisms with `curl -ik -X POST "
                f"{scheme}://{svc.ip}:{svc.port}/wsman` and read the `WWW-Authenticate` headers "
                "(Negotiate/NTLM/Basic) to see how the endpoint expects to authenticate.",
                f"Validate whether a specific credential is accepted (only with credentials you are "
                f"authorized to use) via `crackmapexec winrm {svc.ip} -u <user> -p <pass>` and "
                "observe a success/`(Pwn3d!)` marker without opening a shell.",
                f"If confirming interactively, connect with `evil-winrm -i {svc.ip} -u <user> "
                "-p <pass>` and note only that an interactive PowerShell prompt is returned; do not "
                "run commands beyond `whoami` to prove access.",
                "Record whether the transport is HTTP (5985) or HTTPS (5986) and whether Basic auth "
                "is offered, as both materially affect how easily credentials can be captured or "
                "replayed.",
            ],
            impact="A single valid credential — from password spraying, an NTLM relay, LLMNR/NBT-NS "
                   "poisoning, or a prior credential dump — turns this listener into authenticated "
                   "remote command execution, giving an attacker an interactive shell in that user's "
                   "context on the host. From there the attacker harvests further credentials "
                   "(LSASS, cached logons, tokens) and pivots to additional systems, so one foothold "
                   "commonly cascades into broad lateral movement. If the accepted credential is a "
                   "local or domain administrator, execution runs with high privilege and can lead "
                   "to full host takeover and, via credential harvesting, domain compromise. On the "
                   "5985 HTTP transport — and especially where Basic auth is enabled — the SOAP "
                   "payload and credentials are exposed to interception on the internal network, "
                   "further easing capture and replay.",
            remediation="Restrict WinRM to dedicated management subnets and jump hosts with host and "
                        "network firewall rules so the listener is unreachable from general user and "
                        "untrusted segments. Require the HTTPS transport (5986) with a valid "
                        "certificate and disable the cleartext 5985 listener; set "
                        "`AllowUnencrypted=false` and disable Basic authentication "
                        "(`Set-Item WSMan:\\localhost\\Service\\Auth\\Basic $false`) so only "
                        "Kerberos/Negotiate is accepted. Enforce strong, unique credentials, tier "
                        "administrative accounts, and use LAPS for local-admin passwords to blunt "
                        "credential reuse, layering on just-in-time/PAM access where the tooling "
                        "supports it. Monitor for anomalous WinRM authentication and Event ID "
                        "4624/4625 logon activity to the WSMan service, and ensure NTLM-relay "
                        "defences (SMB/LDAP signing, Extended Protection for Authentication) are in "
                        "place across the domain to cut off a common path to the credentials that "
                        "would abuse this service.",
            evidence=self.grab(out, "http-title", 300) or out[:300],
            references=["https://cwe.mitre.org/data/definitions/284.html",
                        "https://attack.mitre.org/techniques/T1021/006/"],
        ))
        return findings
