"""Helpers for WARP/MASQUE foreign-exit QUIC handoff via free existing proxies.

Pure, testable logic only (no Tk, no subprocess launches):
- pick_existing_foreign_helper(): reuses a live foreign secondary slot if present.
- build_masque_socks_args(): injects --transport h3 / --handshake-via / --handshake-via-fallback.
- prefer_masque_handoff_attempts(): when warp_foreign_exit is enabled on Cloudflare AWG,
  prepends MASQUE profile attempts so the user gets a foreign exit without changing VPN chips.
"""

from __future__ import annotations

import base64
import re
import socket
import ssl
import threading
from typing import Any, Callable, Iterable, List, Optional, Sequence, Tuple

__all__ = [
    "MASQUE_HANDOFF_TARGETS",
    "pick_existing_foreign_helper",
    "pick_live_controller_helper",
    "build_masque_socks_args",
    "prefer_masque_handoff_attempts",
    "default_port_open",
    "redact_proxy_credentials",
    "probe_relay_endpoint",
    "pick_reachable_relay_endpoint",
    "RelayHandoffBridge",
]

MASQUE_HANDOFF_TARGETS = frozenset({
    "162.159.198.1",
    "162.159.198.2",
    "162.159.199.1",
    "162.159.199.2",
})


def default_port_open(port: int, timeout: float = 0.25) -> bool:
    """Return True if 127.0.0.1:<port> accepts a TCP connection."""
    try:
        p = int(port)
        if p < 1 or p > 65535:
            return False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex(("127.0.0.1", p)) == 0
    except OSError:
        return False


def _is_foreign_country(country: str) -> bool:
    code = str(country or "").strip().upper()
    return len(code) == 2 and code.isalpha() and code not in ("RU", "BY", "XX", "ZZ")


def pick_existing_foreign_helper(
    egress_state: Any,
    port_open_fn: Optional[Callable[[int], bool]] = None,
) -> Tuple[str, str]:
    """Return (proxy_url, human_label) from a live foreign secondary slot, or ("", "").

    Checks only loopback ports belonging to Nova's already-running secondary slot
    (e.g., 1379 Nova List SOCKS5, 9050 Tor SOCKS5, 1373/1371 Opera HTTP CONNECT).
    Skips RU/BY exits and closed ports.
    """
    if not isinstance(egress_state, dict):
        return "", ""
    secondary = egress_state.get("secondary")
    if not isinstance(secondary, dict) or not secondary.get("up"):
        return "", ""
    country = str(secondary.get("country") or "").strip().upper()
    foreign_flag = secondary.get("foreign")
    if foreign_flag is False:
        return "", ""
    if foreign_flag is not True and not _is_foreign_country(country):
        return "", ""

    check = port_open_fn or default_port_open
    label_base = str(secondary.get("label") or secondary.get("kind") or "secondary").strip()
    suffix = f" ({country})" if country else ""

    socks_port = int(secondary.get("socks_port") or 0)
    if 1 <= socks_port <= 65535 and check(socks_port):
        return f"socks5://127.0.0.1:{socks_port}", f"{label_base}{suffix}"

    http_port = int(secondary.get("http_port") or 0)
    if 1 <= http_port <= 65535 and check(http_port):
        return f"http://127.0.0.1:{http_port}", f"{label_base}{suffix}"

    return "", ""


def pick_live_controller_helper(
    serving_kind: str,
    is_up: bool,
    country: str,
    label: str,
    port_open_fn: Optional[Callable[[int], bool]] = None,
) -> Tuple[str, str]:
    """Return (proxy_url, human_label) from an in-memory SecondaryVpnController state."""
    kind = str(serving_kind or "").strip().lower()
    if not is_up or not kind or kind == "off":
        return "", ""
    cc = str(country or "").strip().upper()
    if cc in ("RU", "BY"):
        return "", ""
    check = port_open_fn or default_port_open
    lbl = str(label or "").strip()
    suffix = f" ({cc})" if cc else ""

    if kind == "profile":
        base = lbl or "secondary"
        if check(1379):
            return "socks5://127.0.0.1:1379", f"{base}{suffix}"
        if check(1373):
            return "http://127.0.0.1:1373", f"{base}{suffix}"
        return "", ""
    if kind == "opera":
        if check(1371):
            return "http://127.0.0.1:1371", lbl or "Opera (1371)"
        return "", ""
    if kind == "tor":
        if check(9050):
            return "socks5://127.0.0.1:9050", lbl or "Tor (9050)"
        return "", ""
    return "", ""


def build_masque_socks_args(
    base_cmd: Iterable[str],
    foreign_exit: bool,
    handoff_proxy: str,
    fallback: bool = True,
) -> List[str]:
    """Return command args for `nova-go masque socks`, injecting handoff flags when active."""
    cmd = list(base_cmd)
    proxy = str(handoff_proxy or "").strip()
    if not foreign_exit or not proxy:
        return cmd

    out: List[str] = []
    i = 0
    saw_transport = False
    while i < len(cmd):
        tok = cmd[i]
        if tok == "--transport" and i + 1 < len(cmd):
            out.extend(["--transport", "h3"])
            saw_transport = True
            i += 2
            continue
        if tok in ("--handshake-via", "--handshake-via-fallback"):
            i += 2 if (tok == "--handshake-via" and i + 1 < len(cmd)) else 1
            continue
        out.append(tok)
        i += 1
    if not saw_transport:
        out.extend(["--transport", "h3"])
    out.extend(["--handshake-via", proxy])
    if fallback:
        out.append("--handshake-via-fallback")
    else:
        out.append("--handshake-via-fallback=false")
    return out


def prefer_masque_handoff_attempts(
    plan: Iterable[dict],
    masque_attempts: Iterable[dict],
    foreign_exit: bool,
    masque_backend: str,
    cf_group: str,
) -> List[dict]:
    """When foreign_exit is enabled on Cloudflare AWG, prepend MASQUE attempts before AWG.

    Does not duplicate profiles already present in the plan and keeps all original attempts
    as fallback if MASQUE handoff fails.
    """
    items = list(plan or [])
    if not foreign_exit:
        return items
    masque_list = [a for a in (masque_attempts or []) if isinstance(a, dict) and a.get("backend") == masque_backend]
    if not masque_list:
        return items

    # Only prepend when the plan actually contains Cloudflare AWG attempts and no MASQUE attempt already precedes them.
    has_cf_awg = False
    first_masque_idx = None
    first_awg_idx = None
    existing_ids = set()
    for idx, att in enumerate(items):
        if not isinstance(att, dict):
            continue
        prof = att.get("profile") if isinstance(att.get("profile"), dict) else {}
        pid = str(prof.get("id") or "")
        if pid:
            existing_ids.add(pid)
        if att.get("backend") == masque_backend and first_masque_idx is None:
            first_masque_idx = idx
        elif str(prof.get("group") or "") == cf_group:
            has_cf_awg = True
            if first_awg_idx is None:
                first_awg_idx = idx

    if not has_cf_awg:
        return items
    if first_masque_idx is not None and (first_awg_idx is None or first_masque_idx < first_awg_idx):
        return items

    to_insert = []
    for att in masque_list:
        prof = att.get("profile") if isinstance(att.get("profile"), dict) else {}
        pid = str(prof.get("id") or "")
        if pid and pid in existing_ids:
            continue
        to_insert.append(att)
        if pid:
            existing_ids.add(pid)

    if not to_insert:
        return items
    return items[:first_awg_idx] + to_insert + items[first_awg_idx:]


_PROXY_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@")


def redact_proxy_credentials(text: str) -> str:
    """Strip userinfo from any proxy URLs in text so credentials never reach logs or dumps."""
    return _PROXY_CREDS_RE.sub(r"\1", str(text or ""))


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def _open_tcp_via_socks5(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    timeout: float,
) -> socket.socket:
    """Open a raw TCP socket to target_host:target_port via RFC 1928 SOCKS5 NO AUTH (DOMAINNAME)."""
    sock = socket.create_connection((socks_host, int(socks_port)), timeout=timeout)
    try:
        sock.settimeout(timeout)
        # Greeting: VER=5, NMETHODS=1, METHOD=NO_AUTH(0)
        sock.sendall(b"\x05\x01\x00")
        resp = _recv_exact(sock, 2)
        if resp != b"\x05\x00":
            raise OSError("SOCKS5 greeting rejected")
        host_b = target_host.encode("idna")
        if not (1 <= len(host_b) <= 255):
            raise OSError("invalid target host length")
        req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + int(target_port).to_bytes(2, "big")
        sock.sendall(req)
        hdr = _recv_exact(sock, 4)
        if hdr[0] != 5 or hdr[1] != 0:
            raise OSError(f"SOCKS5 connect failed (rep={hdr[1]})")
        atyp = hdr[3]
        if atyp == 1:
            _recv_exact(sock, 4)
        elif atyp == 4:
            _recv_exact(sock, 16)
        elif atyp == 3:
            ln = _recv_exact(sock, 1)[0]
            _recv_exact(sock, ln)
        else:
            raise OSError("unknown SOCKS5 ATYP")
        _recv_exact(sock, 2)
        return sock
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _open_relay_tls(
    relay_host: str,
    relay_port: int,
    timeout: float,
    socks5_upstream: Optional[Tuple[str, int]] = None,
) -> ssl.SSLSocket:
    if socks5_upstream is not None:
        raw = _open_tcp_via_socks5(
            socks5_upstream[0], socks5_upstream[1], relay_host, int(relay_port), timeout
        )
    else:
        raw = socket.create_connection((relay_host, int(relay_port)), timeout=timeout)
    try:
        raw.settimeout(timeout)
        ctx = ssl.create_default_context()
        return ctx.wrap_socket(raw, server_hostname=relay_host)
    except Exception:
        try:
            raw.close()
        except OSError:
            pass
        raise


def probe_relay_endpoint(
    host: str,
    port: int,
    timeout: float = 2.5,
    socks5_upstream: Optional[Tuple[str, int]] = None,
) -> bool:
    """Return True if a TLS connection to host:port succeeds (directly or via SOCKS5)."""
    sock = None
    try:
        sock = _open_relay_tls(host, int(port), float(timeout), socks5_upstream=socks5_upstream)
        return True
    except Exception:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def pick_reachable_relay_endpoint(
    endpoints: Sequence[Tuple[str, int]],
    timeout: float = 1.5,
    socks5_upstream: Optional[Tuple[str, int]] = None,
) -> Optional[Tuple[str, int]]:
    """Return the first (host, port) from endpoints reachable over TLS (probed in parallel), or None."""
    normalized: List[Tuple[str, int]] = []
    for item in (endpoints or ()):
        try:
            normalized.append((str(item[0]), int(item[1])))
        except Exception:
            continue
    if not normalized:
        return None
    if len(normalized) == 1:
        host, port = normalized[0]
        return (host, port) if probe_relay_endpoint(host, port, timeout=timeout, socks5_upstream=socks5_upstream) else None

    done = threading.Event()
    lock = threading.Lock()
    result: List[Optional[Tuple[str, int]]] = [None]
    remaining = [len(normalized)]

    def _worker(host: str, port: int) -> None:
        ok = False
        try:
            ok = probe_relay_endpoint(host, port, timeout=timeout, socks5_upstream=socks5_upstream)
        except Exception:
            ok = False
        with lock:
            if ok and result[0] is None:
                result[0] = (host, port)
                done.set()
            remaining[0] -= 1
            if remaining[0] <= 0:
                done.set()

    for host, port in normalized:
        t = threading.Thread(target=_worker, args=(host, port), daemon=True)
        t.start()
    done.wait(timeout=max(0.1, float(timeout) + 0.25))
    with lock:
        return result[0]


def _read_http_head(sock: socket.socket, max_bytes: int = 16384) -> Tuple[bytes, bytes]:
    """Read until CRLFCRLF (capped at max_bytes). Returns (head_bytes, remainder_bytes)."""
    buf = bytearray()
    while len(buf) < max_bytes:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        idx = buf.find(b"\r\n\r\n")
        if idx != -1:
            end = idx + 4
            return bytes(buf[:end]), bytes(buf[end:])
    raise OSError("incomplete or oversized HTTP header")


class RelayHandoffBridge:
    """Loopback HTTP CONNECT bridge to relay.nova-app.eu (TLS + Basic auth).

    Restricts local callers strictly to MASQUE handoff IPs on port 443 and keeps
    credentials off subprocess command lines and logs.
    """

    def __init__(
        self,
        relay_host: str,
        relay_port: int,
        username: str,
        password: str,
        socks5_upstream: Optional[Tuple[str, int]] = None,
        allowed_targets: Iterable[str] = MASQUE_HANDOFF_TARGETS,
        connect_timeout: float = 6.0,
    ) -> None:
        self.relay_host = str(relay_host)
        self.relay_port = int(relay_port)
        self._auth_header = (
            b"Basic "
            + base64.b64encode(f"{username}:{password}".encode("utf-8"))
        )
        self.socks5_upstream = socks5_upstream
        self.allowed_targets = frozenset(str(t).strip().lower() for t in allowed_targets)
        self.connect_timeout = float(connect_timeout)
        self.outdated = False
        self.local_port = 0

        self._stop_event = threading.Event()
        self._srv_sock: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._active_sockets: set[socket.socket] = set()

    def _track(self, sock: socket.socket) -> None:
        with self._lock:
            self._active_sockets.add(sock)

    def _untrack_close(self, sock: Optional[socket.socket]) -> None:
        if sock is None:
            return
        with self._lock:
            self._active_sockets.discard(sock)
        try:
            sock.close()
        except OSError:
            pass

    def start(self) -> int:
        if self._srv_sock is not None:
            return self.local_port
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(32)
        self._srv_sock = srv
        self.local_port = int(srv.getsockname()[1])
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        return self.local_port

    def _accept_loop(self) -> None:
        srv = self._srv_sock
        if srv is None:
            return
        while not self._stop_event.is_set():
            try:
                client, _addr = srv.accept()
            except OSError:
                break
            if self._stop_event.is_set():
                try:
                    client.close()
                except OSError:
                    pass
                break
            self._track(client)
            t = threading.Thread(target=self._handle_client, args=(client,), daemon=True)
            t.start()

    def _open_upstream(self) -> ssl.SSLSocket:
        return _open_relay_tls(
            self.relay_host,
            self.relay_port,
            self.connect_timeout,
            socks5_upstream=self.socks5_upstream,
        )

    def _send_status(self, client: socket.socket, status: str) -> None:
        try:
            client.sendall(
                f"HTTP/1.1 {status}\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n".encode("latin-1")
            )
        except OSError:
            pass

    def _handle_client(self, client: socket.socket) -> None:
        upstream = None
        try:
            client.settimeout(8.0)
            head, client_extra = _read_http_head(client)
            lines = head.decode("latin-1").split("\r\n")
            parts = lines[0].split()
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                self._send_status(client, "405 Method Not Allowed")
                return
            host_raw, _, port_s = parts[1].rpartition(":")
            host = host_raw.strip("[]").lower()
            try:
                port = int(port_s)
            except ValueError:
                self._send_status(client, "400 Bad Request")
                return
            if port != 443 or host not in self.allowed_targets:
                self._send_status(client, "403 Forbidden")
                return

            try:
                upstream = self._open_upstream()
            except Exception:
                self._send_status(client, "502 Bad Gateway")
                return
            self._track(upstream)
            upstream.settimeout(8.0)
            req = (
                f"CONNECT {host}:443 HTTP/1.1\r\n"
                f"Host: {host}:443\r\n"
                "Proxy-Authorization: "
            ).encode("latin-1") + self._auth_header + b"\r\n\r\n"
            upstream.sendall(req)

            resp_head, upstream_extra = _read_http_head(upstream)
            resp_text = resp_head.decode("latin-1", "replace")
            resp_lines = resp_text.split("\r\n")
            status_line = resp_lines[0] if resp_lines else ""
            if " 407 " in f" {status_line} ":
                for line in resp_lines[1:]:
                    name, sep, val = line.partition(":")
                    if sep and name.strip().lower() == "x-nova-relay-reason":
                        if val.strip().lower() == "outdated-client":
                            self.outdated = True
            client.sendall(resp_head)
            if " 200 " not in f" {status_line} ":
                return

            client.settimeout(None)
            upstream.settimeout(None)
            if client_extra:
                upstream.sendall(client_extra)
            if upstream_extra:
                client.sendall(upstream_extra)

            def _pump(src: socket.socket, dst: socket.socket) -> None:
                try:
                    while not self._stop_event.is_set():
                        data = src.recv(32768)
                        if not data:
                            break
                        dst.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t_up = threading.Thread(target=_pump, args=(client, upstream), daemon=True)
            t_dn = threading.Thread(target=_pump, args=(upstream, client), daemon=True)
            t_up.start()
            t_dn.start()
            t_up.join()
            t_dn.join()
        except Exception:
            pass
        finally:
            self._untrack_close(upstream)
            self._untrack_close(client)

    def stop(self) -> None:
        self._stop_event.set()
        srv = self._srv_sock
        self._srv_sock = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        with self._lock:
            socks = list(self._active_sockets)
            self._active_sockets.clear()
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=1.0)
            self._accept_thread = None
