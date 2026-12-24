"""Lazy ctypes bridge to the Rust `nova_native.dll` library."""

import ctypes
import json
import math
import os
import socket
import struct
import threading

__all__ = [
    "is_loaded",
    "dll_path",
    "call",
    "is_tcp_port_listening",
    "icmp_rtt_ipv4",
    "probe_socks5",
    "render_glass_plate",
    "render_pill_ring",
]

_LOCK = threading.Lock()
_DLL = None
_DLL_PATH = ""
_LOAD_ERROR = None


def _app_root():
    here = os.path.dirname(os.path.abspath(__file__))
    if os.path.basename(here).lower() == "resources":
        return os.path.dirname(here)
    return here


def _candidate_paths():
    root = _app_root()
    return (
        os.path.join(root, "bin", "nova_native.dll"),
        os.path.join(root, "resources", "bin", "nova_native.dll"),
        os.path.join(root, "nova-rs", "target", "release", "nova_native.dll"),
        os.path.join(root, "nova-rs", "target", "debug", "nova_native.dll"),
    )


def _bind_optional(lib, name, argtypes, restype):
    fn = getattr(lib, name, None)
    if fn is None:
        return None
    fn.argtypes = argtypes
    fn.restype = restype
    return fn


def _ensure_loaded():
    global _DLL, _DLL_PATH, _LOAD_ERROR
    if _DLL is not None:
        return _DLL
    with _LOCK:
        if _DLL is not None:
            return _DLL
        if _LOAD_ERROR is not None:
            raise RuntimeError(_LOAD_ERROR)
        for path in _candidate_paths():
            if not os.path.isfile(path):
                continue
            try:
                lib = ctypes.CDLL(path)
                lib.nova_native_abi_version.argtypes = ()
                lib.nova_native_abi_version.restype = ctypes.c_uint32
                lib.nova_native_call.argtypes = (
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.POINTER(ctypes.c_size_t),
                )
                lib.nova_native_call.restype = ctypes.c_void_p
                lib.nova_native_free.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
                lib.nova_native_free.restype = None

                _bind_optional(lib, "nova_native_tcp_port_listening", (ctypes.c_uint16,), ctypes.c_uint32)
                _bind_optional(lib, "nova_native_icmp_rtt", (ctypes.c_uint32, ctypes.c_uint32), ctypes.c_int32)
                _bind_optional(
                    lib,
                    "nova_native_probe_socks5",
                    (
                        ctypes.c_char_p,
                        ctypes.c_size_t,
                        ctypes.c_uint16,
                        ctypes.c_uint32,
                        ctypes.c_uint16,
                        ctypes.c_uint32,
                    ),
                    ctypes.c_int32,
                )
                _bind_optional(
                    lib,
                    "nova_native_render_glass_plate",
                    (
                        ctypes.c_uint32,
                        ctypes.c_uint32,
                        ctypes.c_uint32,
                        ctypes.c_uint8,
                        ctypes.c_uint8,
                        ctypes.c_uint8,
                        ctypes.c_uint8,
                        ctypes.c_uint8,
                        ctypes.c_float,
                        ctypes.POINTER(ctypes.c_size_t),
                    ),
                    ctypes.c_void_p,
                )
                _bind_optional(
                    lib,
                    "nova_native_render_pill_ring",
                    (
                        ctypes.c_uint32,
                        ctypes.c_uint32,
                        ctypes.c_float,
                        ctypes.c_uint8,
                        ctypes.c_uint8,
                        ctypes.c_uint8,
                        ctypes.c_float,
                        ctypes.c_uint8,
                        ctypes.POINTER(ctypes.c_size_t),
                    ),
                    ctypes.c_void_p,
                )

                abi = int(lib.nova_native_abi_version())
                if abi != 1:
                    raise RuntimeError(f"unsupported nova_native ABI version: {abi}")
                _DLL = lib
                _DLL_PATH = path
                return _DLL
            except Exception as exc:
                _LOAD_ERROR = f"Failed to load {path}: {exc}"
                raise RuntimeError(_LOAD_ERROR) from exc
        _LOAD_ERROR = "nova_native.dll not found"
        raise RuntimeError(_LOAD_ERROR)


def is_loaded():
    if _DLL is not None:
        return True
    try:
        _ensure_loaded()
        return True
    except RuntimeError:
        return False


def dll_path():
    _ensure_loaded()
    return _DLL_PATH


def _sanitize_json(obj):
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {k: _sanitize_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_json(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_sanitize_json(v) for v in obj)
    return obj


def call(op, payload=None):
    lib = _ensure_loaded()
    op_bytes = str(op).encode("utf-8")
    clean_payload = {} if payload is None else _sanitize_json(payload)
    req_bytes = json.dumps(clean_payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    out_len = ctypes.c_size_t(0)
    ptr = lib.nova_native_call(
        op_bytes,
        len(op_bytes),
        req_bytes,
        len(req_bytes),
        ctypes.byref(out_len),
    )
    if not ptr:
        raise RuntimeError(f"nova_native_call returned null for {op}")
    try:
        raw = ctypes.string_at(ptr, int(out_len.value))
    finally:
        lib.nova_native_free(ptr, out_len)
    resp = json.loads(raw.decode("utf-8"))
    if not resp.get("ok"):
        raise RuntimeError(resp.get("error") or f"nova_native error for {op}")
    return resp.get("data")


def is_tcp_port_listening(port):
    """Fast OS TCP listen-table check via Rust/iphlpapi -> bool or None if unavailable."""
    try:
        p = int(port)
    except (TypeError, ValueError):
        return False
    if not (0 < p < 65536):
        return False
    try:
        lib = _ensure_loaded()
        fn = getattr(lib, "nova_native_tcp_port_listening", None)
        if fn is None:
            return None
        rc = int(fn(p))
        if rc == 1:
            return True
        if rc == 0:
            return False
    except Exception:
        return None
    return None


def icmp_rtt_ipv4(ipv4_str, timeout_ms=1200):
    """ICMP RTT in ms (int) or None."""
    try:
        ip_be = struct.unpack("!I", socket.inet_aton(str(ipv4_str)))[0]
        lib = _ensure_loaded()
        fn = getattr(lib, "nova_native_icmp_rtt", None)
        if fn is None:
            return None
        rc = int(fn(ip_be, max(1, int(timeout_ms))))
        return rc if rc >= 0 else None
    except Exception:
        return None


def probe_socks5(port, budget_sec=4.0, host="127.0.0.1", target_ip="1.1.1.1", target_port=80):
    """Native SOCKS5 payload probe -> elapsed ms (>= 1) or -1 on failure, or None if unavailable."""
    try:
        lib = _ensure_loaded()
        fn = getattr(lib, "nova_native_probe_socks5", None)
        if fn is None:
            return None
        host_b = str(host or "127.0.0.1").encode("utf-8")
        ip_be = struct.unpack("!I", socket.inet_aton(str(target_ip)))[0]
        budget_ms = max(300, int(round(float(budget_sec) * 1000.0)))
        return int(fn(host_b, len(host_b), int(port), ip_be, int(target_port), budget_ms))
    except Exception:
        return None


def render_glass_plate(width, height, radius, tint=None, scale=1.0):
    """Render `(rgba_bytes, mask_bytes)` for a glass plate, or None if unavailable."""
    lib = _ensure_loaded()
    fn = getattr(lib, "nova_native_render_glass_plate", None)
    if fn is None:
        return None
    w = max(2, int(width))
    h = max(2, int(height))
    r = max(1, min(int(radius), w // 2, h // 2))
    has_tint = 1 if tint is not None else 0
    tr, tg, tb, ta = tuple(int(v) for v in tint[:4]) if tint is not None else (0, 0, 0, 0)
    out_len = ctypes.c_size_t(0)
    ptr = fn(w, h, r, has_tint, tr, tg, tb, ta, float(scale), ctypes.byref(out_len))
    if not ptr:
        return None
    try:
        buf = ctypes.string_at(ptr, int(out_len.value))
    finally:
        lib.nova_native_free(ptr, out_len)
    split = w * h * 4
    if len(buf) != split + w * h:
        return None
    return buf[:split], buf[split:]


def render_pill_ring(width, height, radius, rgb, thickness=1.5, alpha=215):
    """Render `rgba_bytes` for an antialiased pill ring, or None if unavailable."""
    lib = _ensure_loaded()
    fn = getattr(lib, "nova_native_render_pill_ring", None)
    if fn is None:
        return None
    w = max(4, int(width))
    h = max(4, int(height))
    out_len = ctypes.c_size_t(0)
    ptr = fn(
        w,
        h,
        float(radius),
        int(rgb[0]),
        int(rgb[1]),
        int(rgb[2]),
        float(thickness),
        max(0, min(255, int(alpha))),
        ctypes.byref(out_len),
    )
    if not ptr:
        return None
    try:
        buf = ctypes.string_at(ptr, int(out_len.value))
    finally:
        lib.nova_native_free(ptr, out_len)
    return buf if len(buf) == w * h * 4 else None
