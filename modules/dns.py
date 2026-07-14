"""DNS (53) service checks — zone transfer, open recursion, version/NSID
disclosure, cache snooping, and DNSSEC deployment.

Registered on 53/tcp (AXFR is TCP-native), but the checks are protocol-aware:
recursion, NSID/version and cache-snooping are exercised over UDP as well, so the
module still reacts usefully when a DNS service is present on UDP. Everything
here is detection/validation only — no cache poisoning, no dynamic updates, no
recursion abuse; queries are ordinary reads (SOA/TXT/DNSKEY, non-recursive
lookups) that any client is entitled to send.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule


class DNSModule(BaseModule):
    name = "dns"
    ports = [53]
    proto = "tcp"
    service_hints = ["domain", "dns"]

    # Small, popular set probed *non-recursively* for cache snooping (light).
    SNOOP_DOMAINS = ("www.google.com,www.microsoft.com,www.facebook.com,"
                     "www.cloudflare.com,www.amazon.com,www.apple.com")

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; DNS checks skipped")
            return findings

        out = self.nmap(svc, scripts="dns-nsid,dns-recursion,dns-zone-transfer",
                        script_args=f"dns-zone-transfer.domain={svc.hostname}"
                        if svc.hostname else None).out

        # ---- Zone transfer succeeded (records returned). ------------------
        if re.search(r"dns-zone-transfer.*(IN\s+(A|NS|MX|SOA|CNAME))", out, re.S) and \
                "REFUSED" not in out:
            findings.append(self.finding(
                svc,
                title="DNS Zone Transfer (AXFR) Allowed",
                description=("A DNS zone transfer (AXFR, RFC 5936) is the bulk replication mechanism a "
                             "primary name server uses to hand a complete authoritative copy of a zone "
                             "to its secondaries. This server answers AXFR from any client rather than "
                             "only its designated secondaries, so an unauthenticated attacker can pull "
                             "the entire zone file in a single query. Because AXFR returns every record "
                             "set at once — A, AAAA, CNAME, MX, NS, SRV, TXT and PTR — it exposes the "
                             "organisation's complete internal naming scheme in structured form: "
                             "hostnames such as vpn, jira, backup01 and dc01, mail routing, service "
                             "locations, and staging or admin hosts never meant to be reachable. This "
                             "converts slow, noisy subdomain brute-forcing into an instant and complete "
                             "inventory, and on an internal network the disclosed map of servers, their "
                             "roles and their addresses is a ready-made target list for lateral movement "
                             "and privilege escalation."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Identify an authoritative zone and its name servers for the target, e.g. "
                    f"`dig @{svc.ip} <zone> NS +short` and `dig @{svc.ip} <zone> SOA +short`.",
                    f"Request a full zone transfer: `dig axfr @{svc.ip} <zone>`.",
                    "Observe that the server streams the complete record set (many `IN A`, `IN NS`, "
                    "`IN MX` and `IN SOA` lines) instead of returning `Transfer failed` or `REFUSED`, "
                    "which confirms AXFR is served to an unauthorised client.",
                    f"Corroborate with nmap: `nmap -p 53 --script dns-zone-transfer --script-args "
                    f"dns-zone-transfer.domain=<zone> {svc.ip}`.",
                    "Count the distinct hostnames returned to gauge blast radius — the record total "
                    "indicates how much of the internal namespace is exposed.",
                    f"Confirm the access is unauthenticated by re-issuing `dig axfr @{svc.ip} <zone>` "
                    "from a host with no TSIG key configured and observing the transfer still succeeds.",
                ],
                impact=("An attacker obtains a complete authoritative map of the internal environment "
                        "— every server name, address, mail exchanger and service record — without "
                        "touching a single host or generating suspicious scan traffic. This collapses "
                        "the reconnaissance phase: instead of sweeping ranges blindly the attacker "
                        "immediately knows which addresses host domain controllers, databases, backup "
                        "systems, hypervisors and management interfaces, and can prioritise the "
                        "highest-value targets for exploitation and lateral movement. Naming "
                        "conventions leaked in the zone (test, dev, old, legacy) frequently point "
                        "straight at under-patched or forgotten systems. The zone contents also feed "
                        "convincing internal phishing and pretexting, since the attacker can reference "
                        "real hostnames and infrastructure."),
                remediation=("Restrict zone transfers to explicitly authorised secondaries only: in "
                             "BIND set `allow-transfer { <secondary-IPs>; };` (or `allow-transfer "
                             "{ none; };` where there are no secondaries) globally or per zone; on "
                             "Windows DNS set the zone to transfer 'Only to servers listed on the Name "
                             "Servers tab' or a named IP list. Authenticate transfers cryptographically "
                             "with TSIG so a shared key — not merely a source IP — is required "
                             "(`key { ... };` plus `allow-transfer { key <name>; };`). Firewall 53/tcp "
                             "so authoritative servers are unreachable from client and untrusted "
                             "segments, and keep external authoritative service separate from internal "
                             "recursive resolvers. Log and alert on AXFR/IXFR requests from unexpected "
                             "sources."),
                evidence=self.grab(out, "dns-zone-transfer", 900),
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://www.rfc-editor.org/rfc/rfc5936",
                ],
            ))

        # ---- Open recursive resolver. ------------------------------------
        if re.search(r"dns-recursion.*Recursion appears to be enabled", out, re.I):
            findings.append(self.finding(
                svc,
                title="Open DNS Recursion Enabled",
                description=("This name server performs recursive resolution for any client that asks "
                             "rather than restricting recursion to known internal networks. A recursive "
                             "resolver accepts a query for any name, walks the DNS hierarchy on the "
                             "client's behalf and caches the final answer — a service that should only "
                             "be offered to trusted clients. An open resolver is dangerous for two "
                             "independent reasons. First, it is a potent DDoS amplifier: a small "
                             "spoofed-source UDP query (for example an ANY or DNSKEY request) yields a "
                             "much larger response the resolver sends to the forged victim address, "
                             "giving attackers amplification factors of tens of times the request size "
                             "while masking their origin. Second, a broadly reachable recursive cache is "
                             "far more exposed to Kaminsky-style cache poisoning, because any client can "
                             "prime the cache and race forged answers. On an internal engagement an open "
                             "resolver also lets an attacker profile what the organisation resolves and "
                             "pivot toward name-based attacks."),
                cwe="CWE-406: Insufficient Control of Network Message Volume (Amplification)",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
                steps=[
                    f"Confirm the port is serving DNS: `dig @{svc.ip} . NS +short` returns the root "
                    "name servers when the host answers queries.",
                    f"Send a recursive query for an external name the server is not authoritative for: "
                    f"`dig @{svc.ip} google.com A`.",
                    "Observe an answer carrying the `ra` (recursion available) flag with a populated "
                    "ANSWER SECTION rather than a referral, which proves the server recursed on your "
                    "behalf.",
                    f"Corroborate with nmap: `nmap -sU -p53 --script dns-recursion {svc.ip}` and "
                    "confirm it reports `Recursion appears to be enabled`.",
                    f"Gauge amplification potential safely by comparing response and request sizes for "
                    f"one benign query, e.g. `dig @{svc.ip} isc.org DNSKEY`, and note the response byte "
                    "count dig reports.",
                    f"Determine the reachability scope by repeating `dig @{svc.ip} google.com` from the "
                    "least-trusted segment that can route to the host and observing recursion is still "
                    "served.",
                ],
                impact=("The resolver can be conscripted into DNS amplification and reflection DDoS "
                        "attacks against third parties: attackers spoof a victim's source address, "
                        "send small queries, and the server blasts large responses at the victim, "
                        "making the organisation's infrastructure an unwitting participant — with the "
                        "attendant bandwidth cost, blocklisting and reputational damage. Being an open "
                        "cache also raises the practical risk of cache poisoning: a successful spoof "
                        "lets an attacker redirect every client of this resolver to attacker-controlled "
                        "hosts for credential theft or malware delivery. On the internal network, "
                        "unrestricted recursion combined with cache snooping lets an attacker profile "
                        "the organisation's external service usage. In aggregate this is both an "
                        "outbound liability to the internet and an inbound integrity risk to every "
                        "client of the resolver."),
                remediation=("Separate roles: authoritative servers should disable recursion entirely "
                             "(`recursion no;` in BIND options), and recursive resolvers should serve "
                             "only known internal clients via `allow-recursion { <internal-ACLs>; };` "
                             "(and `allow-query-cache`). Never expose a recursive resolver to untrusted "
                             "or internet-facing networks, and enforce this at the firewall as defence "
                             "in depth by blocking inbound 53/udp and 53/tcp to resolvers from those "
                             "segments. Deploy Response Rate Limiting (`rate-limit { responses-per-"
                             "second ...; };` in BIND, or the equivalent in Knot/PowerDNS/NSD) to blunt "
                             "amplification, and apply source-address validation (BCP 38/uRPF) at the "
                             "network edge to curb spoofed traffic. Enable query logging and alert on "
                             "anomalous query volumes or ANY/DNSKEY floods."),
                evidence=self.grab(out, "dns-recursion", 300),
                references=[
                    "https://cwe.mitre.org/data/definitions/406.html",
                    "https://www.rfc-editor.org/rfc/rfc5358",
                ],
            ))

        # ---- version.bind / NSID disclosure ------------------------------
        findings += self._version_disclosure(svc, out)

        # ---- DNS cache snooping (UDP, non-recursive) ---------------------
        findings += self._cache_snoop(svc)

        # ---- DNSSEC not deployed (informational) -------------------------
        findings += self._dnssec_absent(svc)

        if not findings:
            self.log(f"{svc.ip}:{svc.port} DNS: no zone transfer / recursion / disclosure issues")
        return findings

    # ------------------------------------------------------------------ #
    # New checks
    # ------------------------------------------------------------------ #
    def _version_disclosure(self, svc, out) -> List[Finding]:
        """version.bind CHAOS TXT / NSID / id.server disclosure (nmap + dig)."""
        ver = None
        nsid = None

        m = re.search(r"bind\.version:\s*(.+)", out)
        if m:
            ver = m.group(1).strip().strip('"')
        m = re.search(r"(?:NSID:|id\.server:|hostname\.bind:)\s*(.+)", out)
        if m:
            nsid = m.group(1).strip().strip('"')

        # Supplement with dig CHAOS TXT queries (read-only) if available.
        dig_ev = ""
        if self.have("dig"):
            if not ver:
                d = self.sh(["dig", f"@{svc.ip}", "version.bind", "chaos", "txt",
                             "+short", "+time=5", "+tries=1"], timeout=30).out.strip()
                if d and "timed out" not in d.lower() and "no servers could" not in d.lower():
                    d = d.strip().strip('"').strip()
                    if d:
                        ver = d
                        dig_ev = f"dig version.bind CHAOS TXT -> {d}"
            if not nsid:
                d = self.sh(["dig", f"@{svc.ip}", "id.server", "chaos", "txt",
                             "+short", "+time=5", "+tries=1"], timeout=30).out.strip()
                if d and "timed out" not in d.lower() and "no servers could" not in d.lower():
                    d = d.strip().strip('"').strip()
                    if d:
                        nsid = d
                        dig_ev = (dig_ev + "\n" if dig_ev else "") + f"dig id.server CHAOS TXT -> {d}"

        if not (ver or nsid):
            return []

        # A concrete software version (e.g. "9.16.1") is more useful to an
        # attacker (CVE matching) than a bare NSID/hostname string.
        reveals_version = bool(ver) and bool(re.search(r"\d+\.\d+", ver))
        if reveals_version:
            score = 5.3
            vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            detail = f"The server reveals its exact software build ('{ver}'), pinning the resolver to a specific release."
        else:
            score = 3.7
            vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
            bits = []
            if ver:
                bits.append(f"version.bind = '{ver}'")
            if nsid:
                bits.append(f"NSID/id.server = '{nsid}'")
            detail = "The server discloses host-identifying metadata (" + "; ".join(bits) + ")."

        evidence = self.grab(out, "dns-nsid", 400) or dig_ev
        return [self.finding(
            svc,
            title="DNS Server Version / NSID Disclosure",
            description=(
                detail + " Most name servers expose identity metadata through the CHAOS-class "
                "special queries kept for BIND compatibility — version.bind, hostname.bind and "
                "id.server TXT records — and through the EDNS Name Server Identifier option (NSID, "
                "RFC 5001) carried in responses. These fields exist for operational debugging of "
                "anycast and load-balanced fleets, but by default many builds answer them for any "
                "client that asks. A precise version string (for example a specific BIND, Unbound or "
                "PowerDNS release) lets an attacker match the resolver against published CVEs and "
                "select a known exploit or version-specific bypass with no noisy fingerprinting. "
                "NSID, hostname.bind and id.server values frequently leak internal naming "
                "conventions, data-centre or node identifiers, and reveal which member of an anycast "
                "set answered — useful for mapping the fleet and pinning a specific backend. Together "
                "these turn a single unauthenticated read into a reliable software inventory and a "
                "reconnaissance foothold for the rest of the engagement."),
            cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
            cvss_score=score,
            cvss_vector=vector,
            steps=[
                f"Query the version identity record: "
                f"`dig @{svc.ip} version.bind chaos txt +short`.",
                f"Query the node/host identity records: `dig @{svc.ip} hostname.bind chaos txt "
                f"+short` and `dig @{svc.ip} id.server chaos txt +short`.",
                "Observe a non-empty TXT value (for example a version number such as `9.16.1` or a "
                "node label) in the answer, confirming the server discloses identity metadata rather "
                "than returning an empty or REFUSED response.",
                f"Elicit the NSID option directly: `dig @{svc.ip} +nsid . SOA` and look for a "
                "`; NSID:` line in the OPT/additional section of the output.",
                f"Corroborate with nmap: `nmap -sU -p53 --script dns-nsid {svc.ip}` and confirm it "
                "echoes the version and/or NSID string.",
                "If a version number is present, map it to known advisories (search the vendor's "
                "security page or the CVE database for that exact release) to gauge exploitability.",
            ],
            impact=("Knowing the exact resolver software and version lets an attacker skip "
                    "fingerprinting and go straight to version-specific vulnerabilities — remote "
                    "crashes, cache-poisoning weaknesses or RCE tied to a particular BIND/Unbound/"
                    "PowerDNS build — dramatically shortening the path from recon to exploitation. "
                    "Where the disclosed version is end-of-life or unpatched, this single field "
                    "effectively advertises an exploitable target. NSID, hostname.bind and id.server "
                    "strings expose internal naming schemes and anycast/node identifiers that help "
                    "the attacker understand the DNS topology, distinguish and target individual "
                    "backend nodes, and correlate this host with others in the estate. None of this "
                    "is exploitation on its own, but it materially raises the efficiency and "
                    "precision of every subsequent attack against the DNS tier."),
            remediation=(
                "Suppress the version banner: in BIND set `version \"not disclosed\";` (or a generic "
                "string) in the options block; in Unbound set `hide-version: yes`, in NSD set "
                "`hide-version: yes`, and in PowerDNS set `version-string` to an empty or anonymous "
                "value. Disable or genericise the node-identity responses too — `hide-identity: yes` "
                "(Unbound/NSD) and a non-revealing server-id — so hostname.bind, id.server and NSID "
                "no longer leak internal labels. Treat version concealment as defence in depth only: "
                "keep the resolver patched to a current, supported release so even a disclosed "
                "version has no matching public exploit. Where the software supports it, restrict "
                "CHAOS-class and identity queries to trusted management ranges via views/ACLs, and "
                "monitor for scripted version.bind/NSID probes."),
            evidence=evidence,
            references=[
                "https://cwe.mitre.org/data/definitions/200.html",
                "https://nmap.org/nsedoc/scripts/dns-nsid.html",
                "https://www.rfc-editor.org/rfc/rfc5001",
            ],
        )]

    def _cache_snoop(self, svc) -> List[Finding]:
        """Non-recursive cache snooping via nmap dns-cache-snoop (UDP)."""
        snoop = self._udp_nmap(
            svc, "dns-cache-snoop.nse",
            f"dns-cache-snoop.mode=nonrecursive,dns-cache-snoop.domains={{{self.SNOOP_DOMAINS}}}"
        ).out

        m = re.search(r"dns-cache-snoop:\s*(\d+)\s+of\s+\d+\s+tested domains are cached",
                      snoop, re.I)
        cached = int(m.group(1)) if m else 0
        if cached <= 0:
            return []

        return [self.finding(
            svc,
            title="DNS Cache Snooping",
            description=(
                f"This resolver answers non-recursive queries (queries sent with the RD bit cleared) "
                f"out of its cache instead of refusing them: {cached} of the probed popular domains "
                "came back as already resolved. DNS cache snooping abuses the difference between a "
                "cached and an uncached name — a name someone looked up recently is served instantly "
                "from cache with a decremented TTL, whereas an unqueried name yields a referral, an "
                "empty answer or a cache miss. By walking a wordlist of candidate domains with the "
                "recursion-desired bit off, an unauthorised client can therefore infer exactly which "
                "sites and services other users of this resolver have visited, without ever "
                "authenticating. Because the query is non-recursive the resolver fetches nothing on "
                "the attacker's behalf, so the technique is quiet and leaves the cache state intact. "
                "The leaked list of resolved names discloses browsing habits, the third-party SaaS "
                "and vendor services the organisation depends on, and internal or partner hostnames "
                "that help map the environment."),
            cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
            cvss_score=5.3,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            steps=[
                f"Pick a candidate domain and query it without recursion: "
                f"`dig @{svc.ip} +norecurse www.example.com A`.",
                "Interpret the result: a cached name comes back with an ANSWER SECTION and a TTL "
                "noticeably lower than the record's authoritative TTL (it is counting down in the "
                "cache), whereas an uncached name returns no answer or a referral — a decrementing "
                "TTL confirms a prior lookup by another client.",
                f"Establish a baseline with a known-uncached control: `dig @{svc.ip} +norecurse "
                f"thisdoesnotexist-<random>.example A` and observe the miss for comparison.",
                f"Automate across a domain list: `nmap -sU -p53 --script dns-cache-snoop.nse "
                f"--script-args 'dns-cache-snoop.mode=nonrecursive,"
                f"dns-cache-snoop.domains={{www.google.com,www.facebook.com}}' {svc.ip}`.",
                "Observe the script reporting one or more domains as cached, and note the count to "
                "gauge how much usage data is inferable.",
                f"Re-run a snooped name a few seconds apart (`dig @{svc.ip} +norecurse <name> A` "
                "twice) and confirm the TTL decreases between responses, distinguishing a genuine "
                "cache hit from an authoritative answer.",
            ],
            impact=("An attacker can reconstruct the organisation's external service footprint and "
                    "user behaviour purely by polling the resolver's cache — which cloud providers, "
                    "SaaS platforms, banks, VPN endpoints, security vendors and partner domains are "
                    "in use, and roughly when. That intelligence directly enables targeted social "
                    "engineering that references the exact tools staff use, watering-hole selection, "
                    "and identification of security or backup products to evade. Snooped internal or "
                    "partner hostnames extend the reconnaissance map beyond what public sources "
                    "reveal. While cache snooping discloses information rather than granting access, "
                    "it is a low-noise, unauthenticated way to profile the environment that "
                    "meaningfully sharpens follow-on phishing and intrusion attempts."),
            remediation=(
                "Do not expose recursive resolvers or their caches to untrusted networks: restrict "
                "who may receive cached answers with `allow-query-cache { <internal-ACLs>; };` and "
                "`allow-recursion { <internal-ACLs>; };` in BIND (or `access-control:` allow/refuse "
                "rules in Unbound, equivalent ACLs in Knot Resolver/PowerDNS Recursor). Cleanly "
                "separate authoritative name service from recursive resolution on different hosts "
                "and addresses so public-facing servers never carry a client cache to snoop. Enforce "
                "the boundary at the firewall by permitting 53/udp and 53/tcp to the resolver only "
                "from client subnets, and enable query-name minimisation with short cache TTLs where "
                "feasible. Log and alert on high-volume non-recursive query patterns characteristic "
                "of snooping sweeps."),
            evidence=self.grab(snoop, "dns-cache-snoop", 500),
            references=[
                "https://cwe.mitre.org/data/definitions/200.html",
                "https://nmap.org/nsedoc/scripts/dns-cache-snoop.html",
            ],
        )]

    def _dnssec_absent(self, svc) -> List[Finding]:
        """Informational: zone answers but is not DNSSEC-signed (no RRSIG/DNSKEY)."""
        if not (self.have("dig") and svc.hostname):
            return []

        zone = svc.hostname
        r = self.sh(["dig", f"@{svc.ip}", zone, "SOA", "+dnssec",
                     "+time=5", "+tries=1"], timeout=30).out

        # Only judge when the server actually answered authoritatively (NOERROR
        # with an SOA present). Signed zones return RRSIG (and expose DNSKEY);
        # their absence indicates the zone is unsigned.
        if "status: NOERROR" not in r or not re.search(r"\bSOA\b", r):
            return []
        if "RRSIG" in r or "DNSKEY" in r:
            return []

        return [self.finding(
            svc,
            title="DNSSEC Not Deployed",
            description=(
                f"The zone '{zone}' served by this name server is not DNSSEC-signed: a query "
                "carrying the DO (DNSSEC OK) EDNS bit came back NOERROR but with no RRSIG signatures "
                "and no DNSKEY records. DNSSEC (RFC 4033-4035) adds a chain of digital signatures to "
                "DNS data — each record set is signed with the zone's key (RRSIG/DNSKEY) and a DS "
                "record lodged in the parent zone binds that key into a global chain of trust "
                "anchored at the root. Without it, DNS answers are unauthenticated, so a validating "
                "resolver has no way to distinguish a legitimate response from a forged one injected "
                "by an on-path attacker or a cache-poisoning/Kaminsky-style spoofing attack. This is "
                "an integrity gap rather than an exploited flaw, but it removes the only widely "
                "deployed defence that would let clients reject tampered records. It is reported as "
                "informational because the absence of signing is a hardening gap whose real-world "
                "exploitability depends on an attacker being able to inject or race responses."),
            cwe="CWE-325: Missing Cryptographic Step",
            cvss_score=3.7,
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
            steps=[
                f"Query the zone apex with DNSSEC requested: `dig @{svc.ip} {zone} SOA +dnssec`.",
                "Observe a NOERROR response whose ANSWER/AUTHORITY sections carry the SOA but no "
                "accompanying RRSIG record, confirming the answer is unsigned.",
                f"Ask explicitly for the signing keys: `dig @{svc.ip} {zone} DNSKEY +dnssec` and "
                "observe that no DNSKEY records are returned.",
                f"Check the parent for a delegation-signer record: `dig {zone} DS +short "
                f"@<parent-or-public-resolver>` and confirm no DS record exists, proving the zone is "
                "outside the chain of trust.",
                "Optionally validate from a resolver's perspective — a DNSSEC-validating resolver "
                "returns records for this zone without the `ad` (authenticated data) flag, "
                "confirming answers are not cryptographically verifiable.",
                "Conclude that responses for the zone cannot be authenticated end to end, since "
                "neither in-zone signatures nor a parent DS record are present.",
            ],
            impact=("Because answers for this zone carry no cryptographic proof of origin or "
                    "integrity, an attacker positioned to inject or race DNS responses — through "
                    "cache poisoning of a downstream resolver, on-path manipulation, or spoofed UDP "
                    "replies — can substitute forged records undetected by validating clients. "
                    "Redirecting a name such as the mail server, an SSO/identity endpoint, a "
                    "software-update host or an internal application to attacker-controlled "
                    "infrastructure enables credential harvesting, man-in-the-middle interception, "
                    "malware delivery and traffic redirection at scale, affecting every user who "
                    "trusts the poisoned answer. The impact is amplified where the same zone fronts "
                    "authentication or update mechanisms, since one spoofed record can compromise "
                    "many downstream systems. On its own this is a missing safeguard, but it leaves "
                    "DNS spoofing attacks with no cryptographic barrier to detection."),
            remediation=(
                "Sign the zone with DNSSEC: generate a Key-Signing Key and Zone-Signing Key (or a "
                "combined signing key), sign all record sets to produce RRSIGs, and publish the "
                "DNSKEY records — modern servers automate this (BIND `dnssec-policy`, Knot's "
                "automatic signing, PowerDNS `pdnsutil secure-zone`, or a managed provider's "
                "one-click signing). Establish the chain of trust by submitting the DS record for "
                "your KSK to the parent zone through your registrar/registry, and verify with "
                "`dig <zone> DS` at the parent that it is published. Enable automated re-signing "
                "before signature expiry and scheduled KSK/ZSK rollover so the zone never serves "
                "stale or expired signatures. As defence in depth, turn on DNSSEC validation on your "
                "own recursive resolvers and monitor for signature-expiry and validation-failure "
                "events."),
            evidence=self.grab(r, "SOA", 400) or r[:400].strip(),
            references=[
                "https://cwe.mitre.org/data/definitions/325.html",
                "https://www.rfc-editor.org/rfc/rfc4033",
                "https://www.rfc-editor.org/rfc/rfc4035",
            ],
        )]

    # ------------------------------------------------------------------ #
    # Helper: force a UDP nmap invocation regardless of the routed proto.
    # ------------------------------------------------------------------ #
    def _udp_nmap(self, svc, scripts, script_args=None):
        cmd = ["nmap", "-Pn", "-n", "-sU", "--host-timeout",
               str(self.cfg("host_timeout", "4m"))]
        max_rate = self.cfg("nmap_max_rate")
        if max_rate:
            cmd += ["--max-rate", str(max_rate)]
        cmd += ["-p", "53", "--script", scripts]
        if script_args:
            cmd += ["--script-args", script_args]
        cmd += [svc.ip]
        return self.sh(cmd, self.cfg("nmap_timeout", 420))
