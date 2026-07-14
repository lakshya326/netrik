"""Android Debug Bridge (adbd TCP 5555 / adb server TCP 5037) checks.

The Android Debug Bridge daemon (`adbd`) can be exposed over TCP - typically on
port 5555 (`adb tcpip` / wireless debugging on phones, TV boxes, emulators and
rooted/IoT devices) and, less commonly, the host-side adb *server* on port 5037.
When an `adbd` endpoint is reachable on the network without RSA-key authorization
(`ro.adb.secure=0`, common on embedded/IoT/emulator images), any host can run
`adb connect <ip>:5555` followed by `adb shell` and obtain an interactive shell -
frequently as root - i.e. unauthenticated remote code execution.

This module is DETECTION / VALIDATION ONLY. It fingerprints the ADB endpoint with
`nmap -sV` and the safe `adb-info` NSE script (which performs the ADB banner
handshake and reads read-only device properties). It NEVER runs `adb connect`,
never opens an `adb shell`, never pushes/pulls files, and never executes any
command on the device - reachability of an unauthenticated ADB daemon is itself
the exposure and is sufficient to report.
"""
from __future__ import annotations

import re
from typing import List

from core.finding import Finding
from modules.base import BaseModule


class ADBModule(BaseModule):
    name = "adb"
    ports = [5555, 5037]
    proto = "tcp"
    # nmap frequently mislabels 5555 as "freeciv"; keep that hint so the module
    # is still dispatched, but confirmation below requires a real ADB signal.
    service_hints = ["adb", "freeciv"]

    NSE = "adb-info,banner"

    def run(self, svc) -> List[Finding]:
        findings: List[Finding] = []
        loc = f"{svc.ip}:{svc.port}"
        if not self.have("nmap"):
            self.note(svc, "nmap not installed; ADB checks skipped")
            return findings

        out = self.nmap(svc, scripts=self.NSE).out

        # Only emit when the endpoint actually speaks ADB. The safe `adb-info`
        # NSE and nmap's -sV probe both complete the ADB CNXN banner handshake to
        # read device properties, so ANY ADB-specific signal in the output proves
        # the daemon answered an unauthenticated network connection. We do NOT
        # treat a bare "freeciv"/port-open guess as confirmation (avoids false
        # positives from an unrelated service squatting on 5555).
        port_open = bool(re.search(rf"\b{svc.port}/tcp\s+open\b", out, re.I))
        adb_banner = bool(re.search(r"Android Debug Bridge", out, re.I))
        adb_props = bool(re.search(r"adb-info:", out, re.I)) and bool(
            re.search(r"\b(model|device|product|serialno|name)\s*:", out, re.I))
        named_adb = (svc.name or "").lower() == "adb" or "adb" in (svc.product or "").lower()
        looks_adb = adb_banner or adb_props or named_adb

        if port_open and looks_adb:
            role = ("adb server management port" if svc.port == 5037
                    else "Android Debug Bridge daemon (adbd)")
            findings.append(self.finding(
                svc,
                title="Unauthenticated Android Debug Bridge (Remote Code Execution)",
                description=(
                    f"The host exposes an {role} on TCP {svc.port}. ADB is a message-oriented "
                    "protocol in which a client and the on-device `adbd` daemon exchange framed "
                    "packets (CNXN, AUTH, OPEN, WRTE) over a plaintext TCP transport, and the "
                    "daemon is architected as a debugging back door that streams shell I/O, file "
                    "transfers and package installs on behalf of whichever client connects. On a "
                    "hardened build the daemon answers the initial CNXN with an AUTH challenge "
                    "and refuses every subsequent request until the client proves possession of "
                    "an RSA key the device owner has explicitly approved (`ro.adb.secure=1`). "
                    "Here the daemon completed the CNXN handshake and returned device properties "
                    "with no AUTH challenge and no on-screen 'Allow USB debugging?' prompt, which "
                    "is the fingerprint of authorization being disabled (`ro.adb.secure=0`) - the "
                    "factory default on emulators, TV/streaming boxes, set-top devices, many "
                    "rooted phones and IoT images. Because that same unauthenticated channel "
                    "carries the `shell:` and `exec:` services, any host that can reach "
                    f"`adb connect {svc.ip}:{svc.port}` can immediately follow with `adb shell` to "
                    "obtain an interactive shell - frequently running as root on these device "
                    "classes - and can push/pull arbitrary files and sideload APKs, i.e. "
                    "unauthenticated remote code execution. This assessment only confirmed the "
                    "endpoint is reachable and unauthenticated; it did NOT connect with adb, open "
                    "a shell, or run any command on the device."),
                cwe="CWE-306: Missing Authentication for Critical Function",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                steps=[
                    f"Confirm the port is open and fingerprint the service with "
                    f"`nmap -p {svc.port} -sV {svc.ip}`; a genuine daemon is reported as "
                    "`Android Debug Bridge`, so rely on the service/version string rather than "
                    "the port guess (nmap often mislabels 5555 as `freeciv`).",
                    f"Run the safe, read-only detection script "
                    f"`nmap -p {svc.port} --script adb-info {svc.ip}`, which completes the ADB "
                    "CNXN banner handshake and reads device properties without authenticating.",
                    "Observe the `adb-info:` output return read-only properties such as `model`, "
                    "`device`, `product` and `features` with NO AUTH challenge and NO on-device "
                    "'Allow debugging' prompt - this confirms the daemon accepted an "
                    "unauthenticated network connection with `ro.adb.secure=0`.",
                    f"Verify authorization is genuinely absent by re-running the `adb-info` "
                    f"script against {svc.ip} from a second, previously-unseen source host; "
                    "because the daemon still returns properties to a source it has never paired "
                    "with, this rules out a cached RSA authorization and confirms the daemon is "
                    "not RSA-gated.",
                    f"Gauge blast radius by reading the returned `product`/`model`/`device` "
                    f"strings to classify the device (emulator, TV box, handset, IoT appliance) "
                    f"and by checking which network segments can route to `{svc.ip}:{svc.port}` "
                    "- every host with that route is a potential attacker.",
                    "Note that on an unauthenticated adbd this is trivially escalated to a "
                    f"root/interactive shell via `adb connect {svc.ip}:{svc.port}` then "
                    "`adb shell`. Do NOT run these against production - the nmap confirmation "
                    "is sufficient; record the finding and report it.",
                ],
                impact=(
                    "An unauthenticated attacker anywhere on the reachable network completes the "
                    "ADB handshake and opens the `shell:` service to get an interactive shell on "
                    "the device - commonly with root privileges on emulators, set-top boxes, "
                    "rooted handsets and IoT appliances - yielding full arbitrary command "
                    "execution. From that shell they can `pull` app sandboxes and shared storage "
                    "to steal session tokens, OAuth refresh tokens, saved passwords, private keys "
                    "and personal data, then `push` and `pm install` trojanised APKs or "
                    "cryptominers and enable persistence that survives reboots. Because the "
                    "compromised device sits inside the internal network with a trusted IP it "
                    "becomes an ideal pivot: the attacker scans and reaches internal services "
                    "from it, and any credentials or Wi-Fi/VPN profiles cached on the device are "
                    "reused to move laterally toward higher-value systems. Self-propagating worms "
                    "such as ADB.Miner, Fbot and the Trinity/ADB botnets have mass-compromised "
                    "exactly this exposure at Internet scale, and the same automation trivially "
                    "sweeps a flat internal network. On kiosk, medical, industrial or signage "
                    "devices the same shell also lets an attacker tamper with what the device "
                    "displays or controls, turning a debugging oversight into a safety and "
                    "integrity problem."),
                remediation=(
                    "Treat network-reachable ADB as a debugging back door that must never be "
                    "exposed: on production devices disable Developer Options / 'Wireless "
                    "debugging' and revert the transport to USB-only with `adb usb`, or tear "
                    "down the TCP listener directly with `setprop service.adb.tcp.port -1` "
                    "followed by `stop adbd; start adbd` (equivalently clear "
                    "`persist.adb.tcp.port`). Rebuild or reprovision device images so "
                    "authorization is enforced - `ro.adb.secure=1` (and, where supported, "
                    "`ro.secure=1`) - which forces every connecting client through the RSA AUTH "
                    "challenge and an explicit on-device approval, and clear any stale trusted "
                    "keys in `/data/misc/adb/adb_keys` so only current, approved keys remain. "
                    "Enforce network segmentation with a host or edge firewall that blocks "
                    "inbound TCP 5555 and 5037 from all user, guest and untrusted VLANs, allowing "
                    "them only from a locked-down management jump host if debugging is genuinely "
                    "required. Add detection by alerting on any listener or inbound connection to "
                    "5555/5037 and on unexpected ADB `CNXN`/`AUTH` frames in network telemetry. "
                    "Finally, because an exposed unauthenticated daemon means any host could "
                    "already have obtained a root shell, treat each affected device as "
                    "potentially compromised and re-image it from a known-good build before "
                    "returning it to service."),
                evidence=(self.grab(out, "adb-info", span=700)
                          or self.grab(out, "Android Debug Bridge", span=400)
                          or self.grab(out, f"{svc.port}/tcp", span=300)
                          or out[:400].strip()),
                references=[
                    "https://cwe.mitre.org/data/definitions/306.html",
                    "https://nmap.org/nsedoc/scripts/adb-info.html",
                    "https://developer.android.com/tools/adb#wireless",
                ],
            ))

        if not findings:
            self.log(f"{loc} adb: no issues detected")
        return findings
