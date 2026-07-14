"""Pure-Python network probe library (stdlib only).

This module is a dependency-free fallback for the Netrik pentest framework. It is
used when external tools (nmap, testssl, etc.) are unavailable, and for cheap,
targeted checks during a scan. It relies exclusively on the Python standard
library: ``socket``, ``ssl``, ``struct``, ``re`` and ``time``.

Design contract
---------------
* **Never raise to the caller.** Every public function catches all socket/ssl/OS
  errors and returns a safe empty value (``None``, ``False``, ``""``, ``{}`` or
  ``[]``) on failure. A misbehaving service must never crash a scan.
* **Short timeouts.** Every network operation is bounded by a caller-supplied (or
  conservative default) timeout so a hung host cannot stall the framework.
* **Read-only / non-intrusive.** These probes only perform the handshakes and
  standard requests needed to fingerprint a service. Nothing destructive or
  state-mutating is ever sent. The SMB probe sends only the standard negotiate
  request; the TLS probe sends nothing beyond the handshake.

All functions are safe to call against hosts that are down or ports that are
closed -- they simply return the empty value for their type.
"""

from __future__ import annotations

import re
import socket
import ssl
import struct
import time
from typing import Dict, List, Optional, Tuple

__all__ = [
    "port_open",
    "tcp_banner",
    "http_head",
    "tls_info",
    "smb_signing",
    "grab_all",
]


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------

def _connect(ip: str, port: int, timeout: float) -> Optional[socket.socket]:
    """Return a connected TCP socket or ``None`` on any failure.

    The returned socket has its timeout set to ``timeout`` for subsequent
    send/recv calls. Caller owns the socket and must close it.
    """
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((ip, int(port)), timeout=timeout)
        sock.settimeout(timeout)
        return sock
    except Exception:
        # OSError, socket.timeout, ValueError (bad port), etc.
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        return None


def _recv_until(sock: socket.socket, max_bytes: int, timeout: float) -> bytes:
    """Read up to ``max_bytes`` bytes, stopping on close, timeout or limit.

    Never raises: returns whatever was collected so far (possibly empty).
    """
    deadline = time.monotonic() + timeout
    chunks: List[bytes] = []
    total = 0
    try:
        while total < max_bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                sock.settimeout(remaining)
            except Exception:
                pass
            try:
                chunk = sock.recv(min(4096, max_bytes - total))
            except socket.timeout:
                break
            except Exception:
                break
            if not chunk:
                break  # peer closed
            chunks.append(chunk)
            total += len(chunk)
    except Exception:
        pass
    return b"".join(chunks)


def _close(sock: Optional[socket.socket]) -> None:
    """Best-effort close that never raises."""
    if sock is None:
        return
    try:
        sock.close()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Public probes
# ---------------------------------------------------------------------------

def port_open(ip: str, port: int, timeout: float = 1.0) -> bool:
    """Return ``True`` if a TCP connection to ``ip:port`` succeeds.

    A closed port, filtered port, unreachable host or bad argument all return
    ``False``. Never raises.
    """
    sock = _connect(ip, port, timeout)
    if sock is None:
        return False
    _close(sock)
    return True


def tcp_banner(
    ip: str,
    port: int,
    timeout: float = 3.0,
    send: bytes = b"",
    read: int = 2048,
) -> str:
    """Connect to ``ip:port``, optionally send ``send``, return a decoded banner.

    The banner is decoded as UTF-8 with ``errors="replace"``. Returns ``""`` on
    any failure (no connection, no data, error). If ``send`` is provided it is
    written before reading -- callers should only pass a benign nudge (e.g.
    ``b"\\r\\n"`` for line-oriented services such as SMTP/FTP) when a service
    will not speak first.
    """
    sock = _connect(ip, port, timeout)
    if sock is None:
        return ""
    try:
        if send:
            try:
                sock.sendall(send)
            except Exception:
                # Sending failed but the peer may still emit a banner.
                pass
        data = _recv_until(sock, max(0, int(read)), timeout)
    except Exception:
        data = b""
    finally:
        _close(sock)
    if not data:
        return ""
    try:
        return data.decode("utf-8", errors="replace")
    except Exception:
        return ""


def _parse_http_headers(raw: bytes) -> Tuple[int, Dict[str, str], str]:
    """Parse a raw HTTP response head into ``(status, headers, reason)``.

    Returns ``(0, {}, "")`` if the response cannot be parsed.
    """
    headers: Dict[str, str] = {}
    status = 0
    reason = ""
    try:
        head = raw.split(b"\r\n\r\n", 1)[0]
        text = head.decode("iso-8859-1", errors="replace")
        lines = text.split("\r\n")
        if not lines:
            return 0, {}, ""
        status_line = lines[0]
        # e.g. "HTTP/1.1 200 OK"
        m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})\s*(.*)", status_line.strip())
        if m:
            status = int(m.group(1))
            reason = m.group(2).strip()
        for line in lines[1:]:
            if not line or ":" not in line:
                continue
            name, _, value = line.partition(":")
            name = name.strip().lower()
            value = value.strip()
            if not name:
                continue
            if name in headers:
                # Fold duplicate headers (e.g. multiple Set-Cookie).
                headers[name] = headers[name] + ", " + value
            else:
                headers[name] = value
    except Exception:
        return 0, {}, ""
    return status, headers, reason


def _extract_title(body: bytes) -> str:
    """Best-effort extraction of an HTML ``<title>``; ``""`` if absent."""
    try:
        text = body.decode("utf-8", errors="replace")
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
        if m:
            return re.sub(r"\s+", " ", m.group(1)).strip()[:256]
    except Exception:
        pass
    return ""


def _http_request(
    ip: str,
    port: int,
    method: str,
    host: Optional[str],
    tls: bool,
    timeout: float,
) -> Optional[bytes]:
    """Send a single raw HTTP request and return the raw response bytes.

    Returns ``None`` on any failure. Does not follow redirects.
    """
    sock = _connect(ip, port, timeout)
    if sock is None:
        return None
    wrapped: Optional[socket.socket] = None
    try:
        if tls:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                server_name = host if host else None
                wrapped = ctx.wrap_socket(sock, server_hostname=server_name)
                active = wrapped
            except Exception:
                _close(sock)
                return None
        else:
            active = sock

        host_header = host if host else ip
        want_body = method.upper() == "GET"
        request = (
            f"{method} / HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"User-Agent: netrik-probe/1.0\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("iso-8859-1", errors="replace")
        try:
            active.sendall(request)
        except Exception:
            return None
        # HEAD has no body; GET may, so allow a larger read to capture a title.
        cap = 65536 if want_body else 8192
        return _recv_until(active, cap, timeout)
    except Exception:
        return None
    finally:
        _close(wrapped)
        _close(sock)


def http_head(
    ip: str,
    port: int,
    host: Optional[str] = None,
    tls: bool = False,
    timeout: float = 4.0,
) -> dict:
    """Fetch response metadata via ``HEAD /`` (falling back to ``GET /``).

    Returns a dict ``{"status": int, "server": str, "headers": dict,
    "title": str}``. On total failure every field is empty
    (``{"status": 0, "server": "", "headers": {}, "title": ""}``). Redirects are
    **not** followed. ``tls=True`` performs the request over TLS (certificate
    verification disabled, since these are arbitrary internal hosts).
    """
    result: Dict[str, object] = {"status": 0, "server": "", "headers": {}, "title": ""}

    raw = _http_request(ip, port, "HEAD", host, tls, timeout)
    used_get = False

    # Fall back to GET if HEAD failed outright or was rejected/not-allowed.
    if raw is None:
        raw = _http_request(ip, port, "GET", host, tls, timeout)
        used_get = True
    else:
        status, headers, _ = _parse_http_headers(raw)
        if status in (0, 405, 400, 501):
            get_raw = _http_request(ip, port, "GET", host, tls, timeout)
            if get_raw:
                raw = get_raw
                used_get = True

    if not raw:
        return result

    status, headers, _ = _parse_http_headers(raw)
    result["status"] = status
    result["headers"] = headers
    result["server"] = headers.get("server", "")

    if used_get:
        try:
            parts = raw.split(b"\r\n\r\n", 1)
            if len(parts) == 2:
                result["title"] = _extract_title(parts[1])
        except Exception:
            result["title"] = ""

    return result


def _cert_field(field: object) -> str:
    """Flatten a peer-cert subject/issuer structure into a readable string.

    ``getpeercert()`` returns subject/issuer as a tuple of RDN tuples, e.g.
    ``((('commonName', 'example.com'),), (('organizationName', 'Acme'),))``.
    """
    try:
        parts: List[str] = []
        if isinstance(field, (list, tuple)):
            for rdn in field:
                if isinstance(rdn, (list, tuple)):
                    for item in rdn:
                        if isinstance(item, (list, tuple)) and len(item) == 2:
                            parts.append(f"{item[0]}={item[1]}")
        return ", ".join(parts)
    except Exception:
        return ""


def _handshake_version_accepted(ip: str, port: int, want: int, timeout: float) -> bool:
    """Return ``True`` if a TLS handshake pinned to protocol ``want`` succeeds.

    ``want`` is an ``ssl.TLSVersion`` value. Used to detect whether legacy
    protocols (TLS 1.0 / 1.1) are still accepted. Best-effort: any failure --
    including the local OpenSSL refusing to offer the old protocol -- returns
    ``False``.
    """
    sock = _connect(ip, port, timeout)
    if sock is None:
        return False
    wrapped: Optional[socket.socket] = None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = want
            ctx.maximum_version = want
        except (ValueError, OSError):
            # This OpenSSL build won't let us pin that old version at all.
            return False
        # Older protocols need legacy ciphers enabled to complete a handshake.
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except Exception:
            pass
        try:
            wrapped = ctx.wrap_socket(sock, server_hostname=None)
        except Exception:
            return False
        # A completed handshake at the pinned version means it is accepted.
        try:
            negotiated = wrapped.version()
        except Exception:
            negotiated = None
        return bool(negotiated)
    except Exception:
        return False
    finally:
        _close(wrapped)
        _close(sock)


def tls_info(ip: str, port: int, timeout: float = 4.0) -> dict:
    """Perform a TLS handshake and report negotiated parameters and cert info.

    Returns a dict::

        {
            "version": str,            # negotiated protocol, e.g. "TLSv1.3"
            "cipher": (name, ver, bits),
            "cert": {
                "subject": str,
                "issuer": str,
                "notAfter": str,
                "self_signed": bool,
            },
            "sni_ok": bool,            # handshake completed with SNI set
            "weak_protocols": [str],   # legacy protos still ACCEPTED (best-effort)
        }

    On complete failure returns the same shape with empty values and
    ``weak_protocols=[]``. Certificate verification is disabled
    (``CERT_NONE``) so arbitrary internal certs still complete. Nothing is sent
    beyond the handshake itself.
    """
    result: Dict[str, object] = {
        "version": "",
        "cipher": (),
        "cert": {"subject": "", "issuer": "", "notAfter": "", "self_signed": False},
        "sni_ok": False,
        "weak_protocols": [],
    }

    sock = _connect(ip, port, timeout)
    if sock is None:
        return result

    wrapped: Optional[socket.socket] = None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        # Set SNI to the IP where possible; if the server requires a real
        # hostname the handshake may still succeed without matching.
        server_name = ip if _is_hostname_sni_safe(ip) else None
        try:
            wrapped = ctx.wrap_socket(sock, server_hostname=server_name)
        except Exception:
            # Retry once without SNI in case the server rejected it.
            _close(sock)
            sock = _connect(ip, port, timeout)
            if sock is None:
                return result
            try:
                wrapped = ctx.wrap_socket(sock, server_hostname=None)
            except Exception:
                return result
        else:
            result["sni_ok"] = server_name is not None

        try:
            result["version"] = wrapped.version() or ""
        except Exception:
            result["version"] = ""

        try:
            cipher = wrapped.cipher()
            result["cipher"] = cipher if cipher else ()
        except Exception:
            result["cipher"] = ()

        try:
            cert = wrapped.getpeercert()
        except Exception:
            cert = None
        if cert:
            subject = _cert_field(cert.get("subject"))
            issuer = _cert_field(cert.get("issuer"))
            result["cert"] = {
                "subject": subject,
                "issuer": issuer,
                "notAfter": str(cert.get("notAfter", "")),
                "self_signed": bool(subject and issuer and subject == issuer),
            }
    except Exception:
        # Keep whatever partial data was captured; never raise.
        pass
    finally:
        _close(wrapped)
        _close(sock)

    # Best-effort legacy protocol acceptance check (separate connections).
    weak: List[str] = []
    for label, ver in (("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
                        ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None))):
        if ver is None:
            continue
        try:
            if _handshake_version_accepted(ip, port, ver, timeout):
                weak.append(label)
        except Exception:
            pass
    result["weak_protocols"] = weak

    return result


def _is_hostname_sni_safe(value: str) -> bool:
    """Return True if ``value`` is a plausible SNI hostname (not a bare IP).

    SNI is meant to carry hostnames; some stacks dislike an IP literal in SNI.
    We still pass the value but use this to set ``sni_ok`` meaningfully.
    """
    if not value:
        return False
    # Reject obvious IPv4/IPv6 literals for the purpose of "is this a hostname".
    try:
        socket.inet_aton(value)
        return False
    except OSError:
        pass
    if ":" in value:  # crude IPv6 literal check
        return False
    return bool(re.match(r"^[A-Za-z0-9.\-]+$", value))


# ---------------------------------------------------------------------------
# SMB negotiate probe
# ---------------------------------------------------------------------------

def _smb_negotiate_packet() -> bytes:
    """Build a minimal SMB1 negotiate request wrapped in a NetBIOS session header.

    The SMB1 negotiate advertises modern dialects including "SMB 2.???" so a
    server that prefers SMB2/3 will answer with an SMB2 negotiate response,
    letting us parse the SMB2 security mode. Everything is read-only.
    """
    # SMB1 header (32 bytes)
    # Protocol "\xffSMB", command 0x72 (Negotiate), status 0, flags, flags2,
    # PIDHigh, signature(8), reserved, TID, PIDLow, UID, MID.
    header = struct.pack(
        "<4sBIBHHQ2sHHHH",
        b"\xffSMB",   # protocol
        0x72,          # command: Negotiate Protocol
        0x00000000,    # NT status
        0x18,          # flags
        0xC853,        # flags2 (unicode, NT status, extended security)
        0x0000,        # PIDHigh
        0x0000000000000000,  # signature (8 bytes)
        b"\x00\x00",  # reserved
        0x0000,        # TID
        0xFEFF,        # PIDLow
        0x0000,        # UID
        0x0000,        # MID
    )

    dialects = [
        b"\x02NT LM 0.12\x00",
        b"\x02SMB 2.002\x00",
        b"\x02SMB 2.???\x00",
    ]
    dialect_blob = b"".join(dialects)
    # word_count = 0, byte_count = len(dialect_blob)
    body = struct.pack("<B", 0x00) + struct.pack("<H", len(dialect_blob)) + dialect_blob

    smb_message = header + body
    # NetBIOS session service header: type(1)=0x00, then a 3-byte big-endian
    # length. Take the low 3 bytes of a 4-byte big-endian pack.
    nbss = b"\x00" + struct.pack(">I", len(smb_message))[1:]
    return nbss + smb_message


def smb_signing(ip: str, port: int = 445, timeout: float = 4.0) -> Optional[dict]:
    """Probe SMB negotiate and report signing posture. ``None`` if undetermined.

    Sends only the standard SMB negotiate request (passive, read-only) and
    parses the negotiate **response** security mode. Returns::

        {
            "smb2": bool,               # server answered with SMB2/3
            "signing_required": bool,   # signing is mandatory
            "signing_enabled": bool,    # signing is offered/enabled
        }

    Returns ``None`` if the port is closed, the response is malformed, or the
    security mode cannot be located.
    """
    sock = _connect(ip, port, timeout)
    if sock is None:
        return None
    try:
        try:
            sock.sendall(_smb_negotiate_packet())
        except Exception:
            return None
        data = _recv_until(sock, 4096, timeout)
    except Exception:
        return None
    finally:
        _close(sock)

    if not data or len(data) < 5:
        return None

    try:
        # NetBIOS session header is 4 bytes; SMB payload follows.
        payload = data[4:]
        if len(payload) < 4:
            return None
        proto = payload[:4]

        if proto == b"\xfeSMB":
            # --- SMB2/3 negotiate response ---
            # SMB2 header is 64 bytes; the negotiate response body follows.
            # SecurityMode is a 2-byte field at offset 2 of the body.
            #   bit0 (0x01) = signing enabled
            #   bit1 (0x02) = signing required
            if len(payload) < 64 + 4:
                return None
            body = payload[64:]
            if len(body) < 4:
                return None
            security_mode = struct.unpack_from("<H", body, 2)[0]
            signing_enabled = bool(security_mode & 0x0001)
            signing_required = bool(security_mode & 0x0002)
            return {
                "smb2": True,
                "signing_required": signing_required,
                "signing_enabled": signing_enabled or signing_required,
            }

        if proto == b"\xffSMB":
            # --- SMB1 negotiate response ---
            # After the 32-byte header, byte_0 is word_count, then the parameter
            # words. For a successful negotiate, security_mode is the first
            # parameter word (1 byte) right after word_count.
            #   bit0 (0x01) = user-level security
            #   bit2 (0x04) = signing enabled
            #   bit3 (0x08) = signing required
            if len(payload) < 33:
                return None
            word_count = payload[32]
            if word_count == 0 or len(payload) < 34:
                # No parameters -> cannot determine.
                return None
            security_mode = payload[33]
            signing_enabled = bool(security_mode & 0x04)
            signing_required = bool(security_mode & 0x08)
            return {
                "smb2": False,
                "signing_required": signing_required,
                "signing_enabled": signing_enabled or signing_required,
            }
    except Exception:
        return None

    return None


# ---------------------------------------------------------------------------
# Convenience
# ---------------------------------------------------------------------------

def grab_all(ip: str, ports: List[int], timeout: float = 3.0) -> Dict[int, str]:
    """Return ``{port: banner}`` for each port in ``ports``.

    Ports that yield no banner (closed, filtered, or silent) map to ``""``.
    Never raises; a failure on one port does not affect the others.
    """
    results: Dict[int, str] = {}
    if not ports:
        return results
    for port in ports:
        try:
            results[int(port)] = tcp_banner(ip, int(port), timeout=timeout)
        except Exception:
            try:
                results[int(port)] = ""
            except Exception:
                # Un-int-able port value: skip it rather than crash.
                continue
    return results


# ---------------------------------------------------------------------------
# Self-test (harmless): probes localhost only, tolerates nothing listening.
# ---------------------------------------------------------------------------

if __name__ == "__main__":  # pragma: no cover
    _target = "127.0.0.1"
    print(f"[*] Netrik pure-python probe self-test against {_target}")

    # port_open on a port that is almost certainly closed -> should be False,
    # and must not raise.
    try:
        closed = port_open(_target, 9, timeout=0.5)  # discard port, usually closed
        print(f"[*] port_open({_target}:9) -> {closed}")
    except Exception as exc:  # pragma: no cover - contract says never raises
        print(f"[!] port_open raised (contract violation): {exc!r}")

    # Scan a couple of common local ports harmlessly.
    for _p in (22, 80, 443, 445):
        try:
            _is_open = port_open(_target, _p, timeout=0.5)
            print(f"    - {_target}:{_p} open={_is_open}")
            if _is_open and _p in (443,):
                info = tls_info(_target, _p, timeout=2.0)
                print(f"      tls_info: version={info.get('version')!r} "
                      f"cipher={info.get('cipher')} "
                      f"weak={info.get('weak_protocols')}")
            if _is_open and _p == 80:
                head = http_head(_target, _p, timeout=2.0)
                print(f"      http_head: status={head.get('status')} "
                      f"server={head.get('server')!r}")
            if _is_open and _p == 445:
                smb = smb_signing(_target, _p, timeout=2.0)
                print(f"      smb_signing: {smb}")
        except Exception as exc:  # pragma: no cover
            print(f"[!] probe raised for port {_p} (contract violation): {exc!r}")

    # tls_info against a closed port must return the empty shape, not raise.
    try:
        empty = tls_info(_target, 1, timeout=0.5)
        print(f"[*] tls_info on closed port -> version={empty.get('version')!r} "
              f"weak={empty.get('weak_protocols')} (should be empty)")
    except Exception as exc:  # pragma: no cover
        print(f"[!] tls_info raised on closed port (contract violation): {exc!r}")

    print("[*] self-test complete (no exceptions == pass)")
