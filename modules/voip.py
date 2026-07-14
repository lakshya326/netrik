"""SIP / VoIP (5060, 5061 udp+tcp) service checks.

Detection / validation only. We query the supported SIP methods (a single
OPTIONS request) and detect whether the server leaks valid extensions/accounts
through an observable response discrepancy. We never place calls, never send
INVITE floods, and never brute-force registrations or credentials.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule

# SIP methods whose exposure is worth calling out: they enable registration
# hijacking, presence/voicemail subscription, and SIP MESSAGE spam if reachable
# without authentication.
_RISKY_METHODS = ("REGISTER", "SUBSCRIBE", "NOTIFY", "MESSAGE", "PUBLISH", "REFER", "INVITE")

_ALL_METHODS = ("OPTIONS", "INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "SUBSCRIBE",
                "NOTIFY", "MESSAGE", "INFO", "PRACK", "UPDATE", "REFER", "PUBLISH")

# Common SIP stacks / IP-PBX products worth naming in the fingerprint.
_PBX_FINGERPRINT = re.compile(
    r"Asterisk|FreePBX|FreeSWITCH|kamailio|OpenSER|OpenSIPS|Cisco[- ]?CP|3CX|"
    r"Grandstream|Yealink|Polycom|Avaya|Mitel|Sangoma|Elastix|Genesys|Twinkle|"
    r"Linphone|eyeBeam|Zoiper|MicroSIP|Snom", re.I)


class SIPModule(BaseModule):
    name = "sip"
    ports = [5060, 5061]
    proto = "udp"
    service_hints = ["sip"]

    NSE = "banner,sip-methods,sip-enum-users"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; SIP checks skipped")
            return findings

        r = self.nmap(svc, scripts=self.NSE)
        out = r.out
        loc = f"{svc.ip}:{svc.port}"

        # --- optional sipvicious supplements (guarded, bounded, non-flooding) ---
        svmap_out = ""
        if self.have("svmap"):
            # A single OPTIONS probe to fingerprint the SIP device / PBX.
            svmap_out = self.sh(["svmap", "-p", str(svc.port), svc.ip], timeout=120).out
        else:
            self.note(svc, "sipvicious svmap not installed; supplementary SIP fingerprinting skipped")

        svwar_out = ""
        if self.have("svwar"):
            # REGISTER-based enumeration over a small bounded range only. No INVITE,
            # no flooding, no credential guessing.
            svwar_out = self.sh(
                ["svwar", "-m", "REGISTER", "-e", "1000-1030", "-p", str(svc.port), svc.ip],
                timeout=180).out
        else:
            self.note(svc, "sipvicious svwar not installed; supplementary extension enumeration skipped")

        combined = "\n".join(x for x in (out, svmap_out, svwar_out) if x)

        # 1) SIP methods / OPTIONS information disclosure ---------------------
        methods = _extract_methods(out)
        fingerprint = _extract_fingerprint(svc, combined)
        if methods or fingerprint:
            risky = [m for m in _RISKY_METHODS if m in methods]
            ev = (self.grab(out, "sip-methods", 500)
                  or self.grab(svmap_out, "User-Agent", 400)
                  or self.grab(combined, "Server:", 400)
                  or (fingerprint and f"Fingerprint: {fingerprint}")
                  or combined[:400])
            findings.append(self.finding(
                svc,
                title="SIP Service Information Disclosure",
                description=(
                    "This SIP service answers unauthenticated OPTIONS requests (RFC 3261) and "
                    "volunteers its capability profile to any anonymous host that can reach "
                    "UDP/TCP 5060/5061. The server replies to the probe with an Allow header that "
                    "enumerates every SIP request method it will process"
                    + (f" ({', '.join(methods)})" if methods else "")
                    + (f" and fingerprints the underlying SIP stack / IP-PBX as {fingerprint}"
                       if fingerprint else "")
                    + ". "
                    + ("Critically, the advertised set includes "
                       + ", ".join(risky)
                       + "; these are state-changing methods that expose registration, "
                         "presence/voicemail subscription and SIP-messaging surfaces an attacker "
                         "can target directly. " if risky else "")
                    + "Even without an obvious vulnerability, this disclosure hands an attacker the "
                      "exact product and version needed to match the deployment to public CVEs and "
                      "default-credential lists and to tailor extension enumeration, registration "
                      "hijacking and toll-fraud attempts to the specific stack. Because the "
                      "response is unauthenticated it leaves no failed-login trail, so the "
                      "reconnaissance is effectively silent."),
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                cvss_score=3.7,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the SIP listener is reachable rather than filtered: "
                    f"`nmap -sU -p {svc.port} -sV {svc.ip}` (add `-sS -p {svc.port}` to check the "
                    "TCP transport), and note that the service answers instead of silently "
                    "dropping the packet.",
                    f"Send a single unauthenticated OPTIONS probe and read the capability set: "
                    f"`nmap -sU -p {svc.port} --script sip-methods {svc.ip}`.",
                    "Observe the returned `Allow:` method list in the script output, which "
                    "confirms the endpoint reveals its supported methods to any anonymous client"
                    + (", and note the `User-Agent`/`Server` header, which names the SIP stack/PBX "
                       "and its version." if fingerprint else "."),
                    f"Cross-check the fingerprint with sipvicious: `svmap -p {svc.port} {svc.ip}`, "
                    "and confirm the reported User-Agent / product matches the nmap banner.",
                    f"Reproduce with a raw request to rule out an nmap artefact: "
                    f"`sipsak -vv -s sip:100@{svc.ip}:{svc.port}` and verify the identical "
                    "`Allow`/`Server` headers are returned to the direct OPTIONS probe.",
                    f"Gauge blast radius: repeat "
                    f"`nmap -sU -p {svc.port} --script sip-methods {svc.ip}` from a host outside "
                    "the voice/management VLAN and record whether the service still answers, which "
                    "indicates the SIP interface is not restricted to trusted networks.",
                ],
                impact=("This is reconnaissance-grade disclosure, but in a VoIP context it "
                        "materially shortens the path to compromise: knowing the exact PBX product "
                        "and version lets an attacker pull matching public CVEs (Asterisk, "
                        "FreePBX, 3CX and Grandstream builds have all shipped unauthenticated RCE "
                        "or auth-bypass advisories) and default-credential sets instead of probing "
                        "blind. The advertised method list tells the attacker which follow-on "
                        "attacks are even viable - REGISTER for registration hijacking, "
                        "SUBSCRIBE/NOTIFY for presence and voicemail harvesting, MESSAGE for SIP "
                        "spam and phishing. Chained with extension enumeration and weak SIP "
                        "secrets this leads to registration takeover and toll fraud, where the "
                        "attacker places international or premium-rate calls billed to the "
                        "organisation and runs up thousands of dollars over a single weekend. The "
                        "captured signalling also exposes internal extension topology and call "
                        "metadata useful for socially engineering staff."),
                remediation=("Terminate all inbound SIP at a session border controller (SBC) and "
                             "restrict UDP/TCP 5060/5061 to trusted voice/management VLANs with "
                             "firewall ACLs so anonymous hosts cannot probe the stack at all. "
                             "Suppress or genericise the identifying headers - Asterisk/PJSIP "
                             "`useragent=`/`sdpsession=` in `sip.conf`/`pjsip.conf`, FreeSWITCH "
                             "`user-agent-string`, kamailio `server_header`/`user_agent_header` - "
                             "so OPTIONS no longer leaks product and version. Disable every SIP "
                             "method the deployment does not require so the `Allow` set is minimal, "
                             "and enforce authentication on all state-changing methods so an "
                             "unauthenticated OPTIONS yields no actionable capability data. "
                             "Finally, rate-limit and ACL-filter signalling and enable fail2ban or "
                             "the PBX's built-in intrusion detection to flag reconnaissance "
                             "sweeps."),
                evidence=(ev or "").strip()[:900],
                references=[
                    "https://cwe.mitre.org/data/definitions/200.html",
                    "https://nmap.org/nsedoc/scripts/sip-methods.html",
                    "https://datatracker.ietf.org/doc/html/rfc3261",
                ],
            ))

        # 2) SIP user / extension enumeration --------------------------------
        exts, enum_hit, enum_ev = _found_extensions(out, svwar_out)
        if enum_hit:
            listed = (f" Enumerated extensions include: {', '.join(exts[:20])}"
                      + ("..." if len(exts) > 20 else "") + "."
                      if exts else "")
            findings.append(self.finding(
                svc,
                title="SIP User/Extension Enumeration",
                description=(
                    "This SIP server discloses which extensions exist through an observable "
                    "response discrepancy: when a REGISTER, INVITE or OPTIONS names a provisioned "
                    "extension the server replies with a 401/407 authentication challenge (or a "
                    "100 Trying / 180 Ringing), but for an unknown extension it returns 404 Not "
                    "Found - two responses that are trivially distinguishable without any "
                    "credentials. The root cause is that the registrar / user-location service "
                    "evaluates the target account before authentication and reflects its existence "
                    "in the status code, timing or headers instead of returning a uniform "
                    "challenge for every request. An unauthenticated attacker on the network can "
                    "therefore sweep a numeric range - extensions are almost always short "
                    "sequential numbers such as 1000-1099 - and recover the exact dial-plan "
                    "inventory of the PBX." + listed
                    + " Each confirmed extension is a concrete username for the follow-on attack: "
                      "because SIP secrets are frequently weak, numeric, or equal to the extension "
                      "number, a valid-account list is the prerequisite and force-multiplier for "
                      "registration password guessing, call interception and toll fraud "
                      "(fraudulent outbound calls billed to the organisation)."),
                cwe="CWE-204: Observable Response Discrepancy",
                cvss_score=5.3,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                steps=[
                    f"Confirm the SIP service is reachable and identify the registrar: "
                    f"`nmap -sU -p {svc.port} -sV {svc.ip}`.",
                    f"Enumerate valid extensions with the non-intrusive NSE script over a bounded "
                    f"range: `nmap -sU -p {svc.port} --script sip-enum-users {svc.ip} "
                    "--script-args 'sip-enum-users.minext=1000,sip-enum-users.maxext=1099'`.",
                    "Observe that provisioned extensions are reported as Found / "
                    "registration-required (a 401/407 challenge) while unknown numbers return 404 "
                    "Not Found - the differing status codes are the oracle that confirms the "
                    "enumeration.",
                    f"Independently corroborate with sipvicious across a small range: "
                    f"`svwar -m REGISTER -e 1000-1030 -p {svc.port} {svc.ip}` and confirm the same "
                    "extensions appear flagged `reqauth` (authentication-required).",
                    f"Manually verify the oracle on a single pair with raw probes - compare "
                    f"`sipsak -vv -s sip:1000@{svc.ip}:{svc.port}` against "
                    f"`sipsak -vv -s sip:9999@{svc.ip}:{svc.port}` - and confirm a known-good and "
                    "a random extension elicit different status lines.",
                    "Record the full list of recovered extensions and the size of the responsive "
                    "range to gauge how much of the dial plan is exposed; do NOT attempt to "
                    "register, replay, or guess passwords for any extension - enumeration alone "
                    "establishes the finding and password attacks are out of scope for detection.",
                ],
                impact=("This hands any unauthenticated attacker on the network the PBX's complete "
                        "valid-account inventory, converting blind password guessing into a "
                        "targeted attack against a known, finite user list. Because SIP "
                        "registration secrets are notoriously weak - often the extension number "
                        "itself, a short numeric PIN, or a vendor default - a confirmed extension "
                        "list frequently leads straight to registration takeover. With a hijacked "
                        "registration an attacker can place outbound calls billed to the "
                        "organisation (toll fraud to international and premium-rate numbers "
                        "regularly reaches thousands of dollars in a weekend), intercept or "
                        "redirect inbound calls, spoof caller ID for vishing, and reroute or "
                        "listen to voicemail. The same inventory also reveals internal "
                        "staff-to-extension mappings that strengthen social-engineering and "
                        "phishing pretexts against the organisation."),
                remediation=("Make the server's response identical for valid and invalid "
                             "extensions so the enumeration oracle disappears: on Asterisk "
                             "chan_sip set `alwaysauthreject=yes` and `allowguest=no`, on PJSIP "
                             "disable unauthenticated OPTIONS (`allow_unauthenticated_options=no`) "
                             "and ensure endpoints do not leak existence through differential "
                             "responses, and on kamailio/OpenSIPS return a uniform 401 for both "
                             "known and unknown addresses-of-record. Enforce strong, high-entropy "
                             "per-extension secrets (never the extension number or a short PIN) "
                             "and forbid vendor defaults. Add anti-automation - fail2ban or the "
                             "PBX's built-in intrusion detection to lock out hosts generating "
                             "rapid REGISTER/OPTIONS sweeps, plus signalling rate limits at the "
                             "SBC. Finally, restrict SIP to trusted voice VLANs behind a session "
                             "border controller so the enumeration surface is never reachable by "
                             "an arbitrary internal host, and monitor for sequential AoR probes "
                             "and known sipvicious User-Agent strings."),
                evidence=(enum_ev or "").strip()[:900],
                references=[
                    "https://cwe.mitre.org/data/definitions/204.html",
                    "https://nmap.org/nsedoc/scripts/sip-enum-users.html",
                    "https://datatracker.ietf.org/doc/html/rfc3261#section-26",
                ],
            ))

        if not findings:
            self.log(f"{loc} sip: no issues detected")
        return findings


# --------------------------------------------------------------------------- #
# parsing helpers
# --------------------------------------------------------------------------- #
def _extract_methods(out: str) -> List[str]:
    """Pull the advertised SIP method list from nmap sip-methods output."""
    idx = out.lower().find("sip-methods")
    if idx == -1:
        return []
    window = out[idx: idx + 300]
    # Ignore error/no-response cases that carry no method list.
    if (re.search(r"couldn'?t|error|no response|failed|timeout", window, re.I)
            and not re.search(r"\bOPTIONS\b", window)):
        return []
    toks = re.findall(r"\b(" + "|".join(_ALL_METHODS) + r")\b", window)
    seen: List[str] = []
    for t in toks:
        if t not in seen:
            seen.append(t)
    return seen


def _extract_fingerprint(svc, text: str) -> str:
    """Assemble a SIP stack / PBX fingerprint string from banner + headers."""
    parts: List[str] = []
    if svc.product:
        parts.append(f"{svc.product} {svc.version}".strip())
    m = re.search(r"(?:User-Agent|Server)\s*:\s*([^\r\n]+)", text, re.I)
    if m:
        parts.append(m.group(1).strip())
    if not parts:
        pm = _PBX_FINGERPRINT.search(text)
        if pm:
            parts.append(pm.group(0))
    seen: List[str] = []
    for p in parts:
        p = p.strip()
        if p and p not in seen:
            seen.append(p)
    return ", ".join(seen)


def _found_extensions(nmap_out: str, svwar_out: str):
    """Detect enumerated SIP extensions.

    Returns (extensions, enum_hit, evidence). `enum_hit` is True when either the
    nmap sip-enum-users script reports accounts or sipvicious svwar returns a
    populated extension table; the negative "no accounts found" case is excluded.
    """
    exts: List[str] = []
    evidence = ""
    enum_hit = False

    # nmap sip-enum-users -----------------------------------------------------
    nidx = nmap_out.lower().find("sip-enum-users")
    if nidx != -1:
        nwin = nmap_out[nidx: nidx + 1500]
        negative = re.search(r"no\s+(?:accounts?|users?|extensions?).{0,25}found|"
                             r"couldn'?t\s+find\s+any", nwin, re.I)
        positive = re.search(r"\bfound\b|reqauth|registration required|"
                             r"accounts?\s*[:\-]|extensions?\s*[:\-]", nwin, re.I)
        if positive and not negative:
            enum_hit = True
            evidence = _grab(nmap_out, "sip-enum-users", 900)

    # sipvicious svwar table --------------------------------------------------
    if svwar_out:
        rows = re.findall(r"(?m)^\|?\s*'?(\d{2,7})'?\s*[|\s]+(reqauth|noauth)\b", svwar_out)
        for ext, _auth in rows:
            if ext not in exts:
                exts.append(ext)
        if exts:
            enum_hit = True
            if not evidence:
                evidence = _grab(svwar_out, "reqauth", 900) or svwar_out[:900]

    return exts, enum_hit, evidence


def _grab(text: str, marker: str, span: int = 700) -> str:
    """Return a slice of tool output around a marker for evidence."""
    idx = text.lower().find(marker.lower())
    if idx == -1:
        return ""
    return text[max(0, idx - 40): idx + span].strip()
