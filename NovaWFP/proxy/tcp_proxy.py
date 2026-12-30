import asyncio
import argparse
import contextlib
import ctypes
import ipaddress
import json
import logging
import os
import socket
import sys
import time
from collections import deque
from ctypes import wintypes
from pathlib import Path
from typing import Deque, Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parents[2]
# В установленной программе REPO_ROOT уже указывает на каталог resources; при
# запуске из исходников модули Nova лежат в resources/ рядом с nova.pyw.
for _root in (REPO_ROOT / "resources", REPO_ROOT):
    if _root.is_dir() and str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

APP_ROOT = REPO_ROOT.parent if REPO_ROOT.name.lower() == "resources" else REPO_ROOT
from nova_routing_profiles import is_dns_ai_endpoint, dns_ai_route_labels
try:
    import nova_unlisted_route as _unlisted  # noqa: E402  (D75: decision proxy for hosts on no list)
except Exception:  # pragma: no cover - an old install without the module simply has no decision proxy
    _unlisted = None

# `temp/` надо считать опубликованным: его прикладывают к отчётам о проблеме.
# Имя пользователя Windows внутри пути программы опознаёт человека, а для
# классификации приложения нужен хвост пути, а не начало.
try:
    from nova_privacy import redact_user_path, redact_user_paths_in_text
except Exception:  # модуль не найден — лучше писать полный путь, чем упасть
    def redact_user_path(value):
        return value

    def redact_user_paths_in_text(value):
        return value

# Which processes are AI apps: one tuple shared with nova.pyw's matcher (nova_routing_profiles).
try:
    from nova_routing_profiles import AI_APP_PATH_MARKERS
except Exception:  # the module ships beside this one (RESOURCE_ROOT_FILES); without it, no family
    AI_APP_PATH_MARKERS = ()



def _data_path(*parts):
    r"""Данные верхнего уровня (`ip/`, `list/`, `temp/`) лежат НЕ рядом с модулем.

    `REPO_ROOT` — на два уровня выше этого файла: из исходников это корень
    репозитория, где `ip/`, `list/` и `temp/` лежат рядом, а в установленной
    программе — `{app}\resources` (NovaInstaller.iss:78). Установщик же кладёт
    списки и `temp/` в `{app}` (:72), поэтому `{app}\resources\ip` не
    существует и чтение молча давало пустой результат.

    Корень определяется тем же правилом, что и `APP_ROOT` в
    `tgrelay/transparent_relay.py`: перешагнуть каталог по имени `resources`.
    Оно однозначно, а прежняя эвристика — нет и стоила ещё одного тихого отказа
    у установленных пользователей. Она звучала «существующий файл побеждает,
    иначе побеждает корень, в котором есть нужный каталог» и проверялась как
    `candidate.exists() or candidate.parent.is_dir()`. Для файла (`ip/x.txt`)
    это работает: `{app}\resources\ip` не каталог, кандидат отвергается. А для
    САМОГО КАТАЛОГА (`_data_path("ip")`) родителем оказывается корень, который
    существует всегда, — и первый же кандидат `{app}\resources\ip` принимался,
    хотя его нет. Единственный такой вызов — `_load_networks`, и в захвате с ВМ
    это видно строкой `discord-networks=0 telegram-networks=0
    whatsapp-networks=0`: `_is_telegram_target` отвечал False на любой адрес, а
    значит off-list трафик Telegram не разбирался как MTProto (:1819), не
    получал своего порядка егрессов (:860) и не отслеживался на залипание
    (:1947).

    Существующий путь побеждает — файл он или каталог; иначе побеждает `{app}`,
    что верно и для файлов, которые ещё предстоит создать (`temp/*.log`).
    """
    for root in (APP_ROOT, REPO_ROOT):
        candidate = root.joinpath(*parts)
        if candidate.exists():
            return candidate
    return APP_ROOT.joinpath(*parts)


from tgrelay.transport import open_stream  # noqa: E402

# Which egress the "opera-http" slot is right now (Opera or Tor) and whether the primary exits
# abroad: nova.pyw publishes both to temp/vpn-egress.json, this process only reads it. Without the
# module every decision stays what it was before the two-slot model: Opera on 1371, EU to Opera.
try:
    import nova_vpn_slots as _vpn_slots  # noqa: E402
except Exception:  # pragma: no cover - an old install without the module keeps the old routing
    _vpn_slots = None

_EGRESS_STATE_CACHE = (
    _vpn_slots.EgressStateCache(str(_data_path("temp", _vpn_slots.EGRESS_STATE_FILENAME)))
    if _vpn_slots is not None else None
)


def _egress_state():
    if _EGRESS_STATE_CACHE is None:
        return None
    try:
        return _EGRESS_STATE_CACHE.get()
    except Exception:
        return None
try:
    from tgrelay.config import CFPROXY_DEFAULT_DOMAINS, get_cfproxy_domains, get_cfproxy_primary_domains  # noqa: E402
    from tgrelay.transparent_relay import (  # noqa: E402
        TransparentMsgSplitter,
        _connect_websocket_target,
        _likely_media_target,
        _proto_label,
        _resolve_ip,
        _target_dc_hint,
        _ws_domains,
        parse_transparent_init_info,
    )
    from tgrelay.raw_websocket import WsHandshakeError  # noqa: E402
except Exception:  # pragma: no cover - keeps TCP fallback alive if relay deps are absent.
    CFPROXY_DEFAULT_DOMAINS = []
    get_cfproxy_domains = None
    get_cfproxy_primary_domains = None
    TransparentMsgSplitter = None
    WsHandshakeError = Exception
    _connect_websocket_target = None
    _likely_media_target = None
    _proto_label = None
    _resolve_ip = None
    _target_dc_hint = None
    _ws_domains = None
    parse_transparent_init_info = None


LOG = logging.getLogger("nova.wfp.tcp_proxy")

SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS = 0x980000DC
SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT = 0x980000DD
SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS = 0x980000DE

AF_INET = 2
AF_INET6 = 23
IPPROTO_TCP = 6
FWP_IP_VERSION_V4 = 0
FWP_IP_VERSION_V6 = 1

NOVA_WFP_REDIRECT_CONTEXT_MAGIC = 0x4650574E
NOVA_WFP_MAX_IMAGE_PATH = 520

TELEGRAM_TCP_PORTS = {80, 443, 5222, *range(7300, 7311)}


def _env_int(name: str, default: int, minimum: int = 0, maximum: int = 16) -> int:
    try:
        value = int(str(os.environ.get(name, str(default))).strip())
    except Exception:
        value = int(default)
    return max(int(minimum), min(int(maximum), value))


def _env_float(name: str, default: float, minimum: float = 0.05, maximum: float = 30.0) -> float:
    try:
        value = float(str(os.environ.get(name, str(default))).strip())
    except Exception:
        value = float(default)
    return max(float(minimum), min(float(maximum), value))


TG_WS_BRIDGE_MEDIA_ONLY = os.environ.get("NOVA_TG_WS_MEDIA_ONLY", "1").strip().lower() not in {"0", "false", "no"}
TG_WS_BRIDGE_ENABLED = os.environ.get("NOVA_TG_WS_BRIDGE", "1").strip().lower() not in {"0", "false", "no"}
TG_WS_CF_FALLBACK_ENABLED = os.environ.get("NOVA_TG_WS_CF_FALLBACK", "1").strip().lower() not in {"0", "false", "no"}
TG_WS_VERBOSE_FAILURES = os.environ.get("NOVA_TG_WS_VERBOSE_FAILURES", "0").strip().lower() not in {"0", "false", "no"}
TG_WS_STARTUP_PREWARM = os.environ.get("NOVA_TG_WS_STARTUP_PREWARM", "1").strip().lower() not in {"0", "false", "no"}
TG_WS_POOL_SIZE = _env_int("NOVA_TG_WS_POOL_SIZE", 2, minimum=0, maximum=6)
TG_WS_POOL_MAX_AGE = _env_float("NOVA_TG_WS_POOL_MAX_AGE", 45.0, minimum=5.0, maximum=180.0)
TG_INITIAL_PROBE_TIMEOUT = _env_float("NOVA_TG_INITIAL_PROBE_TIMEOUT", 0.35, minimum=0.1, maximum=2.0)
TG_WS_MEDIA_FAST_CLOSE_MS = _env_int("NOVA_TG_WS_MEDIA_FAST_CLOSE_MS", 1500, minimum=250, maximum=10000)
TG_WS_MEDIA_FAST_CLOSE_BYTES = _env_int("NOVA_TG_WS_MEDIA_FAST_CLOSE_BYTES", 4096, minimum=512, maximum=65536)
TG_WS_MEDIA_PASSTHROUGH_TTL = _env_float("NOVA_TG_WS_MEDIA_PASSTHROUGH_TTL", 90.0, minimum=10.0, maximum=600.0)
TG_WS_REDIRECT_IPS = {
    1: "149.154.175.50",
    2: "149.154.167.220",
    3: "149.154.175.100",
    4: "149.154.167.220",
    5: "149.154.171.5",
    203: "91.105.192.100",
}
TG_TCP_FALLBACK_IPS = {
    1: "149.154.175.50",
    2: "149.154.167.51",
    3: "149.154.175.100",
    4: "149.154.167.91",
    5: "149.154.171.5",
    203: "91.105.192.100",
}
TG_WS_CF_FIRST_DCS = {1, 5}

# Games/Auto prefers WARP for everything, and the destination port decides only
# how strict that preference is.
#
# WARP is not a compromise here, it is the fast path: measured three times in a
# row on the real patch object, direct gave 0.06-0.08 MB/s against WARP's
# 13.6-16.7 MB/s. The provider throttles patch.poecdn.com to a crawl, so an
# earlier reading of "direct is 6-10x faster" was taken while WARP was being
# torn down every 20 s by a recovery loop, and is retracted.
#
# The game's own protocol (Path of Exile patches and logs in over raw TCP on
# 12995, gameplay on 20481) is pinned to WARP with no fallback at all: that
# connection is cut mid-session when it runs direct - the client says
# "Disconnected from patching server before patching completed" - so letting it
# escape to Opera or direct buys a broken session and leaks the real IP.
# Bulk HTTP on 80/443 keeps Opera and direct behind WARP instead. A crawling
# download still finishes; a pinned one that cannot reach a dead WARP does not.
GAMES_BULK_HTTP_PORTS = (80, 443)

# Сколько миллисекунд соединение должно продержаться без единого байта в ответ,
# чтобы считать маршрут мёртвым, а не просто оборванным клиентом.
ROUTE_DEAD_MIN_MS = 2500
# DNS-AI over DIRECT: the client sent and nothing came back for this long -> the direct path is swallowing it.
DNS_AI_DIRECT_STALL_SECONDS = 3.0
DNS_AI_STALL_MIN_UNANSWERED = 120
TG_WS_CF_FIRST_MEDIA_DCS = {
    int(item)
    for item in str(os.environ.get("NOVA_TG_WS_CF_FIRST_MEDIA_DCS", "5") or "")
    .replace(";", ",")
    .split(",")
    if item.strip().isdigit()
}
TG_WS_CALL_SAFE_MEDIA_DCS = {
    int(item)
    for item in str(os.environ.get("NOVA_TG_WS_CALL_SAFE_MEDIA_DCS", "2,4,5") or "")
    .replace(";", ",")
    .split(",")
    if item.strip().isdigit()
}
TG_WS_STARTUP_PREWARM_PLAN = (
    (5, False),
    (1, False),
    (2, False),
    (4, False),
    (5, True),
    (2, True),
    (4, True),
)
ROUTING_SETTINGS_PATH = _data_path("temp", "routing_settings.json")
_ROUTING_SETTINGS_CACHE: dict = {}
_ROUTING_SETTINGS_MTIME: float = -1.0
ROUTING_GROUP_ALIASES = {
    "browser": "browser",
    "telegram": "telegram",
    "whatsapp": "whatsapp",
    "discord": "discord",
    "games": "games",
    "poe": "games",
    "obs": "obs",
    "spotify": "spotify",
    "ai_apps": "ai_apps",
    "claude": "ai_apps",
}


def _load_routing_settings() -> dict:
    global _ROUTING_SETTINGS_CACHE, _ROUTING_SETTINGS_MTIME
    try:
        stat = ROUTING_SETTINGS_PATH.stat()
        mtime = float(stat.st_mtime)
    except Exception:
        _ROUTING_SETTINGS_CACHE = {}
        _ROUTING_SETTINGS_MTIME = -1.0
        return {}
    if mtime == _ROUTING_SETTINGS_MTIME and isinstance(_ROUTING_SETTINGS_CACHE, dict):
        return _ROUTING_SETTINGS_CACHE
    try:
        with ROUTING_SETTINGS_PATH.open("r", encoding="utf-8") as f:
            payload = json.load(f)
        if not isinstance(payload, dict):
            payload = {}
    except Exception:
        payload = {}
    _ROUTING_SETTINGS_CACHE = payload
    _ROUTING_SETTINGS_MTIME = mtime
    return payload


_DOMAIN_LISTS_CACHE = {}
_DOMAIN_LISTS_MTIMES = {}


def _load_domain_list(name: str) -> set:
    global _DOMAIN_LISTS_CACHE, _DOMAIN_LISTS_MTIMES
    path = _data_path("list", f"{name}.txt")
    try:
        mtime = path.stat().st_mtime
    except Exception:
        return set()
    if _DOMAIN_LISTS_MTIMES.get(name) == mtime:
        return _DOMAIN_LISTS_CACHE.get(name, set())
    
    domains = set()
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.split("#", 1)[0].strip().lower()
                if line:
                    domains.add(line)
    except Exception:
        pass
    _DOMAIN_LISTS_CACHE[name] = domains
    _DOMAIN_LISTS_MTIMES[name] = mtime
    return domains


# Families whose redirected TLS is dialled upstream by the name in its ClientHello, not by the
# address the app connected to. That address came from the local DNS, and on a machine whose DNS is
# an AI unblocker (dns-ai.ru) it is the unblocker's own proxy (62.60.230.61 for api.anthropic.com):
# CONNECTing to it through the secondary slot reached the unblocker from abroad, which took the
# ClientHello and closed with zero bytes back (measured 2026-10-05, 20 of 20 flows). By name, the
# slot resolves it on its own side and the app reaches the real service from the slot's exit.
DIAL_BY_SNI_FAMILIES = frozenset({"ai_apps"})
TLS_HELLO_READ_TIMEOUT = 1.5
# Discord «Авто»: TLS-порты, на которых первым говорит клиент. Для них ClientHello читается
# заранее, чтобы прямой путь (winws) можно было проверить по первому байту ответа и при
# молчании перейти на VPN, а не повиснуть на 19 секунд.
DISCORD_VERIFY_PORTS = frozenset({443, 2053, 2083, 2087, 2096, 8443})
# D75: loopback CONNECT listener for browser https to hosts on no list (the spare port of the 1369..1379 band).
UNLISTED_PROXY_PORT = 1376
UNLISTED_MAX_CONNECTIONS = 400
UNLISTED_HEAD_TIMEOUT = 5.0


def _looks_like_tls_server_handshake(data: bytes) -> bool:
    """Первая запись ответа сервера — Handshake (0x16, версия 3.x), а не alert (0x15) и не мусор."""
    return len(data) >= 3 and data[0] == 0x16 and data[1] == 0x03
TLS_HELLO_MAX_BYTES = 16384 + 5


def _tls_client_hello_sni(data: bytes) -> str:
    """server_name from a TLS ClientHello record, lowercase; "" when absent or malformed."""
    try:
        if len(data) < 9 or data[0] != 0x16:
            return ""
        record_len = int.from_bytes(data[3:5], "big")
        body = data[5:5 + record_len]
        if len(body) < 4 or body[0] != 0x01:
            return ""
        p = 4 + 2 + 32                                   # handshake header, version, random
        p += 1 + body[p]                                 # session id
        p += 2 + int.from_bytes(body[p:p + 2], "big")    # cipher suites
        p += 1 + body[p]                                 # compression methods
        end = min(len(body), p + 2 + int.from_bytes(body[p:p + 2], "big"))
        p += 2
        while p + 4 <= end:
            ext_type = int.from_bytes(body[p:p + 2], "big")
            ext_len = int.from_bytes(body[p + 2:p + 4], "big")
            p += 4
            if ext_type == 0:
                q, ext_end = p + 2, min(end, p + ext_len)
                while q + 3 <= ext_end:
                    name_type = body[q]
                    name_len = int.from_bytes(body[q + 1:q + 3], "big")
                    q += 3
                    if name_type == 0:
                        name = body[q:q + name_len].decode("ascii", "ignore").strip().lower().rstrip(".")
                        if name and all(c.isalnum() or c in "-." for c in name) and "." in name:
                            return name
                        return ""
                    q += name_len
                return ""
            p += ext_len
    except Exception:
        return ""
    return ""


def _match_domain(host: str, domain_set: set) -> bool:
    host = str(host or "").strip().lower()
    if not host:
        return False
    if host in domain_set:
        return True
    parts = host.split('.')
    for i in range(1, len(parts)):
        suffix = '.'.join(parts[i:])
        if suffix in domain_set:
            return True
    return False


_IP_LISTS_CACHE = {}
_IP_LISTS_MTIMES = {}


def _load_ip_list(name: str) -> list:
    global _IP_LISTS_CACHE, _IP_LISTS_MTIMES
    path = _data_path("ip", f"{name}.txt")
    try:
        mtime = path.stat().st_mtime
    except Exception:
        return []
    if _IP_LISTS_MTIMES.get(name) == mtime:
        return _IP_LISTS_CACHE.get(name, [])
    
    networks = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.split("#", 1)[0].strip()
                if not line:
                    continue
                try:
                    if "/" not in line:
                        if ":" in line:
                            line += "/128"
                        else:
                            line += "/32"
                    networks.append(ipaddress.ip_network(line, strict=False))
                except Exception:
                    pass
    except Exception:
        pass
    _IP_LISTS_CACHE[name] = networks
    _IP_LISTS_MTIMES[name] = mtime
    return networks


def _match_ip(ip_str: str, networks: list) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except Exception:
        return False
    for net in networks:
        if ip in net:
            return True
    return False


def _get_app_route_mode(app_key: str) -> str:
    payload = _load_routing_settings()
    key = ROUTING_GROUP_ALIASES.get(str(app_key or "").strip().lower(), "browser")
    routes = payload.get("routes") if isinstance(payload, dict) else {}
    if isinstance(routes, dict) and routes:
        mode = str(routes.get(key) or "auto").strip().lower()
        if mode not in {"auto", "warp", "opera", "direct"}:
            mode = "auto"
        if key != "browser" and mode == "auto":
            mode = str(routes.get("browser") or "auto").strip().lower()
            if mode not in {"auto", "warp", "opera", "direct"}:
                mode = "auto"
        return mode
    apps = payload.get("apps") if isinstance(payload, dict) else {}
    if not isinstance(apps, dict):
        return "auto"
    mode = str(apps.get(key) or "auto").strip().lower()
    if mode not in {"auto", "warp", "opera", "direct"}:
        mode = "auto"
    return mode


# Жёсткая привязка обещана только Telegram (D29): «Осн.»/«Доп.» в его строке
# означает «этим маршрутом и никаким другим». Discord, WhatsApp, OBS и Games
# остались предпочтением, где режим лишь переставляет порядок попыток.
PINNED_EGRESS_BY_MODE = {"warp": "warp-socks", "opera": "opera-http"}


def _pinned_telegram_egress() -> str:
    return PINNED_EGRESS_BY_MODE.get(_get_app_route_mode("telegram"), "")


def _reorder_route_labels(mode: str, labels: List[str]) -> List[str]:
    normalized = [str(item or "").strip().lower() for item in list(labels or []) if str(item or "").strip()]
    if mode == "warp":
        preferred = ["warp-socks", "opera-http", "direct"]
    elif mode == "opera":
        preferred = ["opera-http", "warp-socks", "direct"]
    elif mode == "direct":
        preferred = ["direct", "warp-socks", "opera-http"]
    else:
        preferred = list(normalized)
    rendered: List[str] = []
    seen = set()
    for label in preferred + normalized:
        if label in normalized and label not in seen:
            seen.add(label)
            rendered.append(label)
    return rendered


class NOVA_WFP_SOCKET_ADDRESS_V1(ctypes.Structure):
    _fields_ = [
        ("ScopeId", wintypes.ULONG),
        ("Port", wintypes.USHORT),
        ("Address", ctypes.c_ubyte * 16),
    ]


class NOVA_WFP_REDIRECT_CONTEXT_V1(ctypes.Structure):
    _fields_ = [
        ("Magic", wintypes.ULONG),
        ("Version", wintypes.ULONG),
        ("ProcessId", wintypes.ULONG),
        ("IpVersion", wintypes.ULONG),
        ("Protocol", wintypes.ULONG),
        ("PreferredEgress", wintypes.ULONG),
        ("TargetFlags", wintypes.ULONG),
        ("Reserved", wintypes.ULONG),
        ("OriginalDestination", NOVA_WFP_SOCKET_ADDRESS_V1),
        ("AppId", wintypes.WCHAR * NOVA_WFP_MAX_IMAGE_PATH),
    ]


class WinsockError(OSError):
    pass


_WSA_IO_PENDING = 997
_WSA = ctypes.windll.Ws2_32
_WSA.WSAGetLastError.restype = ctypes.c_int
_KERNEL32 = ctypes.windll.kernel32

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
MAX_PATH = 260


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * MAX_PATH),
    ]


_KERNEL32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_KERNEL32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
_KERNEL32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_KERNEL32.Process32FirstW.restype = wintypes.BOOL
_KERNEL32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_KERNEL32.Process32NextW.restype = wintypes.BOOL
_KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]
_KERNEL32.CloseHandle.restype = wintypes.BOOL


def _wsa_last_error() -> int:
    return int(_WSA.WSAGetLastError())


def _snapshot_process_parents() -> Dict[int, Tuple[int, str]]:
    snapshot: Dict[int, Tuple[int, str]] = {}
    handle = _KERNEL32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if int(handle) == int(INVALID_HANDLE_VALUE):
        return snapshot
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not _KERNEL32.Process32FirstW(handle, ctypes.byref(entry)):
            return snapshot
        while True:
            snapshot[int(entry.th32ProcessID)] = (int(entry.th32ParentProcessID), str(entry.szExeFile or ""))
            if not _KERNEL32.Process32NextW(handle, ctypes.byref(entry)):
                break
    finally:
        with contextlib.suppress(Exception):
            _KERNEL32.CloseHandle(handle)
    return snapshot


def _socket_handle(sock: socket.socket) -> wintypes.HANDLE:
    return wintypes.HANDLE(sock.fileno())


def _wsa_ioctl_out(sock: socket.socket, control_code: int, max_size: int = 8192) -> bytes:
    out_buffer = ctypes.create_string_buffer(max_size)
    bytes_returned = wintypes.DWORD(0)
    result = _WSA.WSAIoctl(
        _socket_handle(sock),
        wintypes.DWORD(control_code),
        None,
        0,
        out_buffer,
        max_size,
        ctypes.byref(bytes_returned),
        None,
        None,
    )
    if result != 0:
        raise WinsockError(_wsa_last_error(), f"WSAIoctl({control_code:#x}) failed")
    return out_buffer.raw[: bytes_returned.value]


def _wsa_ioctl_set(sock: socket.socket, control_code: int, payload: bytes) -> None:
    in_buffer = ctypes.create_string_buffer(payload)
    bytes_returned = wintypes.DWORD(0)
    result = _WSA.WSAIoctl(
        _socket_handle(sock),
        wintypes.DWORD(control_code),
        in_buffer,
        len(payload),
        None,
        0,
        ctypes.byref(bytes_returned),
        None,
        None,
    )
    if result != 0:
        raise WinsockError(_wsa_last_error(), f"WSAIoctl({control_code:#x}) failed")


def query_redirect_records(sock: socket.socket) -> bytes:
    return _wsa_ioctl_out(sock, SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS, 8192)


def query_redirect_context(sock: socket.socket) -> bytes:
    return _wsa_ioctl_out(sock, SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT, 4096)


def set_redirect_records(sock: socket.socket, redirect_records: bytes) -> None:
    if redirect_records:
        _wsa_ioctl_set(sock, SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS, redirect_records)


def _format_socket_address(address: NOVA_WFP_SOCKET_ADDRESS_V1, ip_version: int) -> Tuple[str, int]:
    port = int(address.Port)
    if ip_version in {FWP_IP_VERSION_V4, 4, AF_INET}:
        packed = bytes(address.Address[:4])
        return socket.inet_ntop(AF_INET, packed), port
    if ip_version in {FWP_IP_VERSION_V6, 6, AF_INET6}:
        packed = bytes(address.Address[:16])
        return socket.inet_ntop(AF_INET6, packed), port
    raise ValueError(f"unsupported ip version: {ip_version}")


def parse_redirect_context(payload: bytes) -> Optional[NOVA_WFP_REDIRECT_CONTEXT_V1]:
    if not payload or len(payload) < ctypes.sizeof(NOVA_WFP_REDIRECT_CONTEXT_V1):
        return None
    ctx = NOVA_WFP_REDIRECT_CONTEXT_V1.from_buffer_copy(payload[: ctypes.sizeof(NOVA_WFP_REDIRECT_CONTEXT_V1)])
    if int(ctx.Magic) != NOVA_WFP_REDIRECT_CONTEXT_MAGIC:
        return None
    return ctx


async def _bridge_streams(reader1, writer1, reader2, writer2, initial_up: int = 0, initial_down: int = 0,
                          stall_after: float = 0.0, stall_info: Optional[dict] = None):
    """Relay both directions until one side closes.

    `stall_after` > 0 also ends the bridge when the client has sent something that the upstream has not answered
    with a single byte for that many seconds (`stall_info["stalled"]` is set): a TLS handshake that completes and a
    path that then swallows the requests, which neither the connect-time attempt loop nor the byte counters can see
    once the server flight has been relayed (G145). The caller marks the route bad, so the client's retry takes the next one."""
    counters = {"client_to_upstream": int(initial_up), "upstream_to_client": int(initial_down)}
    started = time.monotonic()
    marks = {"client_to_upstream": started if initial_up else 0.0,
             "upstream_to_client": started if initial_down else 0.0}
    unanswered = {"bytes": 0 if initial_down else int(initial_up)}     # what the client sent since the upstream last said anything

    async def _pipe(src, dst, counter_key: str):
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                counters[counter_key] += len(data)
                marks[counter_key] = time.monotonic()
                if counter_key == "client_to_upstream":
                    unanswered["bytes"] += len(data)
                else:
                    unanswered["bytes"] = 0
                dst.write(data)
                await dst.drain()
        finally:
            with contextlib.suppress(Exception):
                dst.close()

    async def _watch_stall():
        while True:
            await asyncio.sleep(0.5)
            sent, answered = marks["client_to_upstream"], marks["upstream_to_client"]
            # A bare TLS Finished (about 64 bytes) needs no answer: only real requests count.
            if (sent > answered and unanswered["bytes"] >= DNS_AI_STALL_MIN_UNANSWERED
                    and time.monotonic() - sent >= stall_after):
                if stall_info is not None:
                    stall_info["stalled"] = True
                return

    tasks = [
        asyncio.create_task(_pipe(reader1, writer2, "client_to_upstream")),
        asyncio.create_task(_pipe(reader2, writer1, "upstream_to_client")),
    ]
    if stall_after and stall_after > 0:
        tasks.append(asyncio.create_task(_watch_stall()))
    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    if stall_info is not None and stall_info.get("stalled"):
        for stream in (writer1, writer2):
            with contextlib.suppress(Exception):
                stream.close()
    for task in pending:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task
    for task in done:
        with contextlib.suppress(Exception):
            await task
    elapsed_ms = int((time.monotonic() - started) * 1000)
    return counters["client_to_upstream"], counters["upstream_to_client"], elapsed_ms


class NovaWfpTcpProxy:
    def __init__(self, host: str = "0.0.0.0", port: int = 17870, log_func=None):
        self.host = host
        self.port = int(port)
        self.server = None
        self.stop_event = asyncio.Event()
        self.log_func = log_func or (lambda message: LOG.info(message))
        self._route_cache = {}
        self._route_cache_ttl = 300.0
        self._last_routing_settings_mtime = -1.0
        self._bad_route_cache = {}
        self._bad_route_cache_ttl = 90.0
        self._webview_host_family_cache = {}
        self._tg_ws_bad_until = {}
        self._tg_ws_media_passthrough_until = {}
        self._tg_ws_media_fail_streak = {}
        self._tg_ws_pool: Dict[Tuple[int, bool], Deque[Tuple[object, float, str]]] = {}
        self._tg_ws_refilling = set()
        self._warp_socks_probe_until = 0.0
        self._warp_socks_probe_ok = False
        self._discord_networks = self._load_networks("discord*.txt")
        self._telegram_networks = self._load_networks("telegram*.txt")
        self._whatsapp_networks = self._load_networks("whatsapp*.txt")
        self.log_func(
            f"[NovaWFP][Proxy] discord-networks={len(self._discord_networks)} "
            f"telegram-networks={len(self._telegram_networks)} whatsapp-networks={len(self._whatsapp_networks)}"
        )
        if TG_WS_BRIDGE_ENABLED and TG_WS_POOL_SIZE > 0:
            self.log_func(
                f"[NovaWFP][TGWS] warm-pool enabled size={TG_WS_POOL_SIZE} max_age={int(TG_WS_POOL_MAX_AGE)}s"
            )

    @staticmethod
    def _app_family_from_app_id(app_id: str) -> str:
        lower = str(app_id or "").replace("/", "\\").lower()
        process_name = lower.rsplit("\\", 1)[-1]
        if process_name.startswith("dns-ai") and process_name.endswith(".exe"):
            return "dns_ai"
        if process_name in {"pathofexilesteam.exe", "pathofexile_x64steam.exe"}:
            return "games-steam-direct"
        if any(token in lower for token in ("telegram.exe", "ayugram.exe", "novagram.exe", "telegram desktop")):
            return "telegram"
        if any(token in lower for token in ("discord.exe", "discordcanary.exe", "discordptb.exe", "discord\\update.exe", "discordcanary\\update.exe", "discordptb\\update.exe")):
            return "discord"
        if (
            "whatsapp.exe" in lower
            or "whatsapp.root.exe" in lower
            or "whatsapp\\app.exe" in lower
        ):
            return "whatsapp"
        if any(token in lower for token in ("obs64.exe", "obs32.exe", "obs-studio")):
            return "obs"
        if any(token in lower for token in ("\\spotify\\spotify.exe", "spotifyab.spotifymusic", "studio by spotify labs")):
            return "spotify"
        if any(token in lower for token in AI_APP_PATH_MARKERS):
            return "ai_apps"
        if "pathofexile" in lower or "path of exile" in lower or " poe" in lower or lower.endswith("\\poe") or "client.exe" in lower:
            return "games"
        return ""

    def _resolve_webview_host_family(self, process_id: int) -> str:
        try:
            pid = int(process_id or 0)
        except Exception:
            pid = 0
        if pid <= 0:
            return ""
        now = time.monotonic()
        cached = self._webview_host_family_cache.get(pid)
        if cached and (now - float(cached[1] or 0.0) <= 15.0):
            return str(cached[0] or "")
        family = ""
        try:
            snapshot = _snapshot_process_parents()
            current_pid = pid
            visited = set()
            for _ in range(8):
                if current_pid <= 0 or current_pid in visited:
                    break
                visited.add(current_pid)
                parent_pid, exe_name = snapshot.get(current_pid, (0, ""))
                lower_name = str(exe_name or "").strip().lower()
                if lower_name in {"whatsapp.exe", "whatsapp.root.exe"}:
                    family = "whatsapp"
                    break
                current_pid = int(parent_pid or 0)
        except Exception:
            family = ""
        self._webview_host_family_cache[pid] = (family, now)
        return family

    def _load_networks(self, pattern: str):
        nets = []
        try:
            ip_dir = _data_path("ip")
            for path in sorted(ip_dir.glob(str(pattern))):
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    for raw_line in f:
                        line = raw_line.split("#", 1)[0].strip()
                        if not line:
                            continue
                        try:
                            nets.append(ipaddress.ip_network(line, strict=False))
                        except Exception:
                            continue
        except Exception:
            return []
        return nets

    def _is_telegram_target(self, host: str) -> bool:
        try:
            addr = ipaddress.ip_address(str(host).strip())
        except Exception:
            return False
        for net in self._telegram_networks:
            try:
                if addr in net:
                    return True
            except Exception:
                continue
        return False

    def _is_discord_target(self, host: str) -> bool:
        try:
            addr = ipaddress.ip_address(str(host).strip())
        except Exception:
            return False
        for net in self._discord_networks:
            try:
                if addr in net:
                    return True
            except Exception:
                continue
        return False

    def _is_whatsapp_target(self, host: str) -> bool:
        try:
            addr = ipaddress.ip_address(str(host).strip())
        except Exception:
            return False
        for net in self._whatsapp_networks:
            try:
                if addr in net:
                    return True
            except Exception:
                continue
        return False

    @staticmethod
    def _route_scope_value(route_scope: str) -> str:
        value = str(route_scope or "").strip().lower()
        return value or "-"

    @staticmethod
    def _route_scope_family(route_scope: str) -> str:
        value = str(route_scope or "").strip().lower()
        if not value:
            return ""
        return value.split("|", 1)[0]

    def _route_label_cache_get(self, target_host: str, target_port: int, route_scope: str = "") -> Optional[str]:
        try:
            mtime = float(ROUTING_SETTINGS_PATH.stat().st_mtime)
        except Exception:
            mtime = -1.0
        if mtime != self._last_routing_settings_mtime:
            self._last_routing_settings_mtime = mtime
            self._route_cache.clear()
            self.log_func("[NovaWFP][Proxy] Routing settings modification detected. Route cache cleared.")
        key = f"{self._route_scope_value(route_scope)}|{str(target_host).strip()}:{int(target_port)}"
        now = time.monotonic()
        entry = self._route_cache.get(key)
        if not entry:
            return None
        label, expires_at = entry
        if now >= float(expires_at):
            self._route_cache.pop(key, None)
            return None
        label = str(label or "").strip()
        if self._route_label_is_bad(target_host, target_port, label, route_scope=route_scope):
            self._route_cache.pop(key, None)
            return None
        return label or None

    def _route_label_cache_put(self, target_host: str, target_port: int, label: str, route_scope: str = "") -> None:
        try:
            key = f"{self._route_scope_value(route_scope)}|{str(target_host).strip()}:{int(target_port)}"
            self._route_cache[key] = (str(label or "").strip(), time.monotonic() + self._route_cache_ttl)
        except Exception:
            return

    def _route_label_cache_pop(self, target_host: str, target_port: int, route_scope: str = "") -> None:
        try:
            key = f"{self._route_scope_value(route_scope)}|{str(target_host).strip()}:{int(target_port)}"
            self._route_cache.pop(key, None)
        except Exception:
            return

    def _remember_route_outcome(
        self,
        target_host: str,
        target_port: int,
        route_scope: str,
        sent_bytes: int,
        received_bytes: int,
        duration_ms: int,
    ) -> bool:
        """Забыть маршрут, который открылся, но не принёс ни байта.

        `_route_label_cache_put` вызывается сразу после открытия соединения —
        то есть маршрут закрепляется на 5 минут ещё до того, как по нему прошёл
        хоть один байт. Одной неудачи хватало, чтобы прилипнуть к мёртвому пути.
        Наблюдалось живьём: у Discord попытка через WARP отваливается по
        таймауту в 0.75 с, пока туннель занят закачкой патча, поэтому
        соединение уходило в `direct` и там закреплялось — а `direct` для
        162.159.133.234 заблокирован. Дальше 8 соединений подряд молчали по
        19 секунд каждое, ни разу не попробовав WARP заново.

        Отправили и не получили ничего — значит запоминать нечего.
        """
        try:
            if int(sent_bytes) > 0 and int(received_bytes) == 0 and int(duration_ms) >= ROUTE_DEAD_MIN_MS:
                self._route_label_cache_pop(target_host, int(target_port), route_scope=route_scope)
                return True
        except Exception:
            return False
        return False

    def _bad_route_key(self, target_host: str, target_port: int, label: str, route_scope: str = "") -> str:
        return (
            f"{self._route_scope_value(route_scope)}|{str(target_host).strip()}:{int(target_port)}|"
            f"{str(label or '').strip()}"
        )

    def _route_label_is_bad(self, target_host: str, target_port: int, label: str, route_scope: str = "") -> bool:
        label = str(label or "").strip()
        if not label:
            return False
        keys = [
            self._bad_route_key(target_host, target_port, label, route_scope=route_scope),
            self._bad_route_key(target_host, 0, label, route_scope=route_scope),
        ]
        expires_at = None
        active_key = None
        for key in keys:
            expires_at = self._bad_route_cache.get(key)
            if expires_at:
                active_key = key
                break
        if not expires_at:
            return False
        if time.monotonic() >= float(expires_at):
            if active_key:
                self._bad_route_cache.pop(active_key, None)
            return False
        return True

    def _bad_route_cache_put(
        self,
        target_host: str,
        target_port: int,
        label: str,
        route_scope: str = "",
        ttl: Optional[float] = None,
        all_ports: bool = False,
    ) -> None:
        label = str(label or "").strip()
        if not label:
            return
        try:
            cache_port = 0 if all_ports else int(target_port)
            self._bad_route_cache[self._bad_route_key(target_host, cache_port, label, route_scope=route_scope)] = (
                time.monotonic() + float(ttl or self._bad_route_cache_ttl)
            )
            self._route_label_cache_pop(target_host, target_port, route_scope=route_scope)
        except Exception:
            return

    @staticmethod
    def _attempt_by_label(label: str) -> Optional[dict]:
        mapping = {
            "warp-socks": {
                "kind": "socks5",
                "host": "127.0.0.1",
                "port": 1370,
                "label": "warp-socks",
                "timeout": 2.5,
                "first_byte_timeout": 1.4,
            },
            "opera-http": {
                "kind": "http",
                "host": "127.0.0.1",
                "port": 1371,
                "label": "opera-http",
                "timeout": 3.0,
                "first_byte_timeout": 2.4,
            },
            "direct": {"kind": "direct", "label": "direct", "timeout": 8.0, "first_byte_timeout": 8.0},
            "opera-bootstrap-socks": {
                "kind": "socks5",
                "host": "192.168.0.148",
                "port": 8080,
                "label": "opera-bootstrap-socks",
                "timeout": 4.0,
                "first_byte_timeout": 3.0,
            },
        }
        if label == "warp-socks" and _vpn_slots is not None:
            state = _egress_state()
            if state is not None:
                attempt = _vpn_slots.primary_attempt(state, timeout=2.5, first_byte_timeout=1.4)
                if attempt is not None:
                    return attempt
        if label == "opera-http" and _vpn_slots is not None:
            # The secondary slot: Opera's 1371, or Tor's HTTP CONNECT port when Tor is the reserve.
            state = _egress_state()
            if state is not None:
                return _vpn_slots.secondary_http_attempt(state, timeout=3.0, first_byte_timeout=2.4)
        return dict(mapping[label]) if label in mapping else None

    def _ai_apps_auto_labels(self, target_host: str, target_port: int) -> List[str]:
        """Route labels an AI app may use on «Авто»; empty means the connection is refused."""
        state = _egress_state()
        labels = [
            {"primary": "warp-socks", "secondary": "opera-http"}[slot]
            for slot in _vpn_slots.ai_apps_auto_slots_from_state(state)
        ]
        if not labels and _vpn_slots.ai_apps_direct_allowed(state):
            labels = ["direct"]
        if not labels:
            now = time.monotonic()
            if now - float(getattr(self, "_ai_block_logged_at", 0.0) or 0.0) >= 30.0:
                self._ai_block_logged_at = now
                self.log_func(
                    f"[NovaWFP][Proxy] ai_apps: {target_host}:{target_port} закрыто — ни у main, ни у second нет "
                    "выхода вне России/Беларуси, а DNS-AI не включён (без утечки напрямую)."
                )
        return labels

    @staticmethod
    def _primary_carries_eu_traffic() -> bool:
        """The primary tunnel is up and exits outside Russia, so EU-list traffic may take it."""
        state = _egress_state()
        if not state:
            return False
        primary = state.get("primary") or {}
        return bool(primary.get("up") and primary.get("foreign"))

    @staticmethod
    def _effective_first_byte_timeout(attempt: dict, telegram_media: bool = False) -> float:
        try:
            base_timeout = max(0.2, float(attempt.get("first_byte_timeout") or 1.5))
        except Exception:
            base_timeout = 1.5
        if not telegram_media:
            return base_timeout
        label = str(attempt.get("label") or attempt.get("kind") or "").strip().lower()
        if label == "warp-socks":
            return max(base_timeout, 4.2)
        if label == "opera-http":
            return max(base_timeout, 3.4)
        if label == "direct":
            return max(base_timeout, 3.0)
        return max(base_timeout, 3.0)

    @staticmethod
    def _route_transport_label(route_label: str) -> str:
        route_label = str(route_label or "").strip().lower()
        if "via warp-socks" in route_label:
            return "warp-socks"
        if "via opera-http" in route_label:
            return "opera-http"
        if "via direct" in route_label:
            return "direct"
        return ""

    def _warp_socks_available(self) -> bool:
        now = time.monotonic()
        if now < float(self._warp_socks_probe_until or 0.0):
            return bool(self._warp_socks_probe_ok)
        port = 1370
        if _vpn_slots is not None:
            state = _egress_state()
            if state is not None:
                attempt = _vpn_slots.primary_attempt(state)
                if not attempt or not attempt.get("port"):
                    self._warp_socks_probe_ok = False
                    self._warp_socks_probe_until = now + 0.7
                    return False
                port = int(attempt["port"])
        ok = False
        sock = None
        try:
            sock = socket.socket(AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.18)
            ok = int(sock.connect_ex(("127.0.0.1", port))) == 0
        except Exception:
            ok = False
        finally:
            with contextlib.suppress(Exception):
                if sock is not None:
                    sock.close()
        self._warp_socks_probe_ok = bool(ok)
        self._warp_socks_probe_until = now + (2.0 if ok else 0.7)
        return bool(ok)

    def _tg_ws_should_keep_pooled(self, route_label: str) -> bool:
        transport = self._route_transport_label(route_label)
        if not transport or transport == "warp-socks":
            return True
        return not self._warp_socks_available()

    def _build_attempts_for_target(
        self,
        target_host: str,
        target_port: int,
        preferred_egress: int,
        telegram_media: bool = False,
        app_family: str = "",
        route_scope: str = "",
    ) -> List[dict]:
        app_family = str(app_family or "").strip().lower()
        if app_family == "dns_ai" or is_dns_ai_endpoint(target_host, target_port):
            # Live DoH latency owns this order; site preferences and old DIRECT caches do not.
            labels = dns_ai_route_labels(self._warp_socks_available(),
                                          self._attempt_by_label("opera-http") is not None)
            healthy = [label for label in labels if not self._route_label_is_bad(
                target_host, target_port, label, route_scope=route_scope)]
            attempts = []
            for label in healthy or labels:
                attempt = self._attempt_by_label(label)
                if attempt:
                    attempt = dict(attempt)
                    attempt["timeout"] = min(float(attempt.get("timeout") or 3), 2.0)
                    attempts.append(attempt)
            return attempts
        if app_family == "games-steam-direct":
            direct_attempt = self._attempt_by_label("direct")
            return [direct_attempt] if direct_attempt else []
        is_discord_target = self._is_discord_target(target_host) or app_family == "discord"
        is_telegram_target = self._is_telegram_target(target_host)
        is_telegram_app = app_family == "telegram"
        is_whatsapp_target = self._is_whatsapp_target(target_host) or app_family == "whatsapp"
        if is_discord_target:
            if preferred_egress == 2:
                attempts = ["opera-http", "warp-socks", "direct"]
            elif preferred_egress == 3:
                attempts = ["direct", "warp-socks", "opera-http"]
            else:
                attempts = ["warp-socks", "opera-http", "direct"]
        elif is_telegram_target:
            # Keep Telegram on WARP by default and avoid early direct fallback:
            # direct path is frequently shaped and can break MTProto key exchange.
            attempts = ["warp-socks", "opera-http", "direct"]
            if self._warp_socks_available():
                attempts = ["warp-socks", "opera-http"]
        elif is_telegram_app:
            # Telegram app also talks to non-Telegram endpoints during calls/bootstrap.
            # Do not force strict MTProto DC routing rules onto those hosts.
            # Media/helpers on non-standard ports behave differently from small
            # bootstrap helpers on 443: they often stall badly via Opera/direct
            # and then work immediately via WARP. Keep those on WARP-first.
            if int(target_port or 0) not in (80, 443, 5222, 5228):
                attempts = ["warp-socks", "direct", "opera-http"]
            else:
                attempts = ["opera-http", "direct", "warp-socks"]
        elif is_whatsapp_target:
            if preferred_egress == 2:
                attempts = ["opera-http", "warp-socks", "direct"]
            elif preferred_egress == 3:
                attempts = ["direct", "warp-socks", "opera-http"]
            else:
                # WhatsApp direct frequently stalls on shaped networks. Keep it
                # as the final emergency path, not the first fallback after WARP.
                attempts = ["warp-socks", "opera-http", "direct"]
        else:
            if preferred_egress == 2:
                attempts = ["opera-http", "direct", "warp-socks"]
            else:
                attempts = ["direct", "warp-socks", "opera-http"]

        route_mode_key = ""
        if is_telegram_target or is_telegram_app:
            route_mode_key = "telegram"
        elif is_discord_target:
            route_mode_key = "discord"
        elif is_whatsapp_target:
            route_mode_key = "whatsapp"
        elif app_family == "games":
            route_mode_key = "games"
        elif app_family == "obs":
            route_mode_key = "obs"
        elif app_family == "spotify":
            route_mode_key = "spotify"
        elif app_family == "ai_apps":
            route_mode_key = "ai_apps"
        route_mode = _get_app_route_mode(route_mode_key) if route_mode_key else "auto"
        # Discord «Авто» = сначала напрямую (winws десинхронизирует список discord.txt, включая
        # discord-attachments-uploads-prd.storage.googleapis.com), затем основной VPN, затем доп.
        # Раньше ip/discord, cloudflare и list/main переводили «Авто» в warp, и звонок шёл через VPN.
        discord_auto = route_mode_key == "discord" and route_mode == "auto"
        if discord_auto:
            route_mode = "direct"
        # ИИ-приложения на «Авто» (owner 2026-11-14): только main, затем second — и только если их выход
        # не в России/Беларуси; напрямую — лишь когда DNS-AI уже ведёт DNS. Списки main/second и
        # Cloudflare-адреса здесь ничего не решают: имя ИИ-сервиса не должно уйти домой «по пути».
        ai_auto = route_mode_key == "ai_apps" and route_mode == "auto" and _vpn_slots is not None
        if ai_auto:
            route_mode = "direct"
        games_auto_warp = route_mode_key == "games" and route_mode == "auto"
        is_eu_route_target = False
        if route_mode == "auto":
            if games_auto_warp:
                route_mode = "warp"
            else:
                exclude_domains = _load_domain_list("exclude")
            if route_mode == "auto" and _match_domain(target_host, exclude_domains):
                route_mode = "direct"
            elif route_mode == "auto":
                ru_domains = _load_domain_list("ru")
                u_ru_domains = _load_domain_list("u_ru")
                if _match_domain(target_host, ru_domains) or _match_domain(target_host, u_ru_domains):
                    route_mode = "warp"
                else:
                    eu_domains = _load_domain_list("eu")
                    u_eu_domains = _load_domain_list("u_eu")
                    if _match_domain(target_host, eu_domains) or _match_domain(target_host, u_eu_domains):
                        route_mode = "opera"
                        is_eu_route_target = True
                    else:
                        ru_ips = _load_ip_list("ru")
                        u_ru_ips = _load_ip_list("u_ru")
                        cf_ips = _load_ip_list("cloudflare")
                        dc_ips = _load_ip_list("discord")
                        is_cf = _match_ip(target_host, cf_ips)
                        if _match_ip(target_host, ru_ips) or _match_ip(target_host, u_ru_ips) or (is_cf and route_mode_key != "games") or _match_ip(target_host, dc_ips):
                            route_mode = "warp"

                        else:
                            eu_ips = _load_ip_list("eu")
                            u_eu_ips = _load_ip_list("u_eu")
                            if _match_ip(target_host, eu_ips) or _match_ip(target_host, u_eu_ips):
                                route_mode = "opera"
                                is_eu_route_target = True
        if route_mode != "auto":
            for label in ("warp-socks", "opera-http", "direct"):
                if label not in attempts:
                    attempts.append(label)
            attempts = _reorder_route_labels(route_mode, attempts)
            if is_eu_route_target and route_mode == "opera":
                # EU traffic has to leave Russia. The secondary always does; the primary does
                # only when its measured exit is abroad (Proton, or Cloudflare outside Russia) --
                # then it goes first and the secondary becomes its fallback (nova_vpn_slots).
                if self._primary_carries_eu_traffic() and self._warp_socks_available():
                    attempts = ["warp-socks", "opera-http"]
                else:
                    attempts = ["opera-http"]

        # The game's own protocol port is pinned to WARP while the local SOCKS
        # listener is active: launcher and gameplay retries must not silently
        # escape through Opera/direct or inherit a transient bad-route decision.
        # Bulk HTTP is deliberately left unpinned - see GAMES_BULK_HTTP_PORTS.
        if (
            games_auto_warp
            and int(target_port or 0) not in GAMES_BULK_HTTP_PORTS
            and self._warp_socks_available()
        ):
            attempts = ["warp-socks"]
            try:
                for cache_port in (int(target_port or 0), 0):
                    self._route_label_cache_pop(target_host, cache_port, route_scope=route_scope)
                    self._bad_route_cache.pop(
                        self._bad_route_key(
                            target_host,
                            cache_port,
                            "warp-socks",
                            route_scope=route_scope,
                        ),
                        None,
                    )
            except Exception:
                pass

        if (is_telegram_target or is_telegram_app) and route_mode != "direct":
            attempts = [label for label in attempts if label != "direct"]
            if not attempts:
                attempts = ["warp-socks", "opera-http"]

        # «Осн.»/«Доп.» в строке Telegram — привязка, а не предпочтение.
        # Переупорядочивание выше оставляло соседний егресс в хвосте, и первая
        # же осечка выбранного слота уводила трафик туда молча: в настройках
        # «Доп.», в реальности — Основной. Ровно это и просили прекратить.
        if (is_telegram_target or is_telegram_app) and route_mode in ("warp", "opera"):
            attempts = [PINNED_EGRESS_BY_MODE[route_mode]]

        if ai_auto:
            attempts = self._ai_apps_auto_labels(target_host, target_port)

        cached_label = self._route_label_cache_get(target_host, target_port, route_scope=route_scope)
        if cached_label in attempts:
            attempts = [cached_label] + [item for item in attempts if item != cached_label]

        filtered_attempts = [
            label for label in attempts
            if not self._route_label_is_bad(target_host, target_port, label, route_scope=route_scope)
        ]
        if filtered_attempts:
            attempts = filtered_attempts

        rendered = []
        for label in attempts:
            attempt = self._attempt_by_label(label)
            if attempt:
                if discord_auto:
                    # Прямой путь проверяется по первому байту (см. DISCORD_VERIFY_PORTS), поэтому
                    # каждому шагу нужно времени больше, чем в старой цепочке «warp за 0.75 с».
                    if label == "direct":
                        attempt["timeout"] = min(float(attempt.get("timeout") or 8.0), 2.0)
                        attempt["first_byte_timeout"] = min(float(attempt.get("first_byte_timeout") or 8.0), 2.5)
                    elif label == "warp-socks":
                        attempt["timeout"] = max(float(attempt.get("timeout") or 2.5), 2.5)
                        attempt["first_byte_timeout"] = max(float(attempt.get("first_byte_timeout") or 1.4), 3.0)
                    elif label == "opera-http":
                        attempt["timeout"] = max(float(attempt.get("timeout") or 3.0), 3.0)
                        attempt["first_byte_timeout"] = max(float(attempt.get("first_byte_timeout") or 2.4), 3.5)
                elif is_discord_target:
                    if label == "warp-socks":
                        attempt["timeout"] = min(float(attempt.get("timeout") or 2.5), 0.75)
                        attempt["first_byte_timeout"] = min(float(attempt.get("first_byte_timeout") or 1.4), 0.9)
                    elif label == "opera-http":
                        attempt["timeout"] = min(float(attempt.get("timeout") or 3.0), 1.8)
                        attempt["first_byte_timeout"] = min(float(attempt.get("first_byte_timeout") or 2.4), 1.8)
                elif is_telegram_target and telegram_media:
                    if label == "warp-socks":
                        attempt["timeout"] = max(float(attempt.get("timeout") or 2.5), 3.2)
                        attempt["first_byte_timeout"] = max(float(attempt.get("first_byte_timeout") or 1.4), 5.8)
                    elif label == "direct":
                        attempt["timeout"] = max(float(attempt.get("timeout") or 1.2), 2.2)
                        attempt["first_byte_timeout"] = max(float(attempt.get("first_byte_timeout") or 1.4), 3.2)
                    elif label == "opera-http":
                        attempt["timeout"] = max(float(attempt.get("timeout") or 3.0), 2.8)
                        attempt["first_byte_timeout"] = max(float(attempt.get("first_byte_timeout") or 2.4), 3.8)
                elif is_telegram_target:
                    if label == "warp-socks":
                        attempt["timeout"] = max(float(attempt.get("timeout") or 2.5), 2.8)
                        attempt["first_byte_timeout"] = max(float(attempt.get("first_byte_timeout") or 1.4), 2.6)
                    elif label == "opera-http":
                        attempt["timeout"] = min(float(attempt.get("timeout") or 3.0), 2.0)
                        attempt["first_byte_timeout"] = min(float(attempt.get("first_byte_timeout") or 2.4), 2.0)
                    elif label == "direct":
                        attempt["timeout"] = min(float(attempt.get("timeout") or 1.2), 1.0)
                        attempt["first_byte_timeout"] = min(float(attempt.get("first_byte_timeout") or 1.4), 1.2)
                elif is_telegram_app:
                    if int(target_port or 0) not in (80, 443, 5222, 5228):
                        if label == "warp-socks":
                            attempt["timeout"] = min(float(attempt.get("timeout") or 2.5), 1.2)
                            attempt["first_byte_timeout"] = min(float(attempt.get("first_byte_timeout") or 1.4), 1.2)
                        elif label == "direct":
                            attempt["timeout"] = min(float(attempt.get("timeout") or 1.2), 0.4)
                            attempt["first_byte_timeout"] = min(float(attempt.get("first_byte_timeout") or 1.4), 0.4)
                        elif label == "opera-http":
                            attempt["timeout"] = min(float(attempt.get("timeout") or 3.0), 0.8)
                            attempt["first_byte_timeout"] = min(float(attempt.get("first_byte_timeout") or 2.4), 0.8)
                    else:
                        if label == "warp-socks":
                            attempt["timeout"] = min(float(attempt.get("timeout") or 2.5), 1.0)
                            attempt["first_byte_timeout"] = min(float(attempt.get("first_byte_timeout") or 1.4), 1.0)
                        elif label == "direct":
                            attempt["timeout"] = min(float(attempt.get("timeout") or 1.2), 0.35)
                            attempt["first_byte_timeout"] = min(float(attempt.get("first_byte_timeout") or 1.4), 0.35)
                        elif label == "opera-http":
                            attempt["timeout"] = min(float(attempt.get("timeout") or 3.0), 1.1)
                            attempt["first_byte_timeout"] = min(float(attempt.get("first_byte_timeout") or 2.4), 1.1)
                egress = str(attempt.get("egress") or "").strip().lower()
                if label == "warp-socks" and egress in ("opera", "tor") and _vpn_slots is not None:
                    fresh = _vpn_slots.primary_attempt({"primary": {"kind": egress}}) or {}
                    if fresh:
                        attempt["timeout"] = max(float(attempt.get("timeout") or 0.0), float(fresh.get("timeout") or 0.0))
                        attempt["first_byte_timeout"] = max(
                            float(attempt.get("first_byte_timeout") or 0.0),
                            float(fresh.get("first_byte_timeout") or 0.0),
                        )
                elif label == "opera-http" and egress in ("tor", "profile"):
                    # The per-app caps above are tuned for Opera's ~1 s local CONNECT. Tor builds a
                    # circuit first and an own profile dials its node abroad per flow; capped the
                    # same way, every such attempt would time out. Each kind's own floor is in
                    # nova_vpn_slots, which is the only place that knows them.
                    fresh = _vpn_slots.secondary_http_attempt({"secondary": {"kind": egress}})
                    attempt["timeout"] = max(float(attempt.get("timeout") or 0.0), fresh["timeout"])
                    attempt["first_byte_timeout"] = max(
                        float(attempt.get("first_byte_timeout") or 0.0), fresh["first_byte_timeout"])
                rendered.append(attempt)
        return rendered

    def _fallback_target(self) -> Optional[Tuple[str, int]]:
        raw = str(os.environ.get("NOVA_WFP_PROXY_TARGET", "")).strip()
        if not raw or ":" not in raw:
            return None
        host, port = raw.rsplit(":", 1)
        try:
            return host.strip(), int(port)
        except Exception:
            return None

    def _divert_state_path(self) -> str:
        return str(
            os.environ.get(
                "NOVA_DIVERT_REDIRECT_MAP",
                str(_data_path("temp", "NovaDivertRedirectMap.json")),
            )
            or ""
        ).strip()

    async def _lookup_divert_context(self, peer) -> Optional[dict]:
        if not peer:
            return None
        try:
            peer_host = str(peer[0])
            peer_port = int(peer[1])
        except Exception:
            return None
        path = self._divert_state_path()
        if not path or not os.path.exists(path):
            return None
        # Give WinDivert map writer enough time during startup bursts and
        # during flow-close races where the redirected socket reaches the
        # proxy slightly after the original flow is already being torn down.
        for _attempt in range(40):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    payload = json.load(f)
                entries = payload.get("tcp") if isinstance(payload, dict) else {}
                if not isinstance(entries, dict):
                    entries = {}
                now = time.time()
                exact = entries.get(f"{peer_host}:{peer_port}")
                candidates = [exact] if isinstance(exact, dict) else []
                if not candidates:
                    for value in entries.values():
                        if not isinstance(value, dict):
                            continue
                        try:
                            if int(value.get("local_port") or 0) == peer_port:
                                candidates.append(value)
                        except Exception:
                            continue
                if not candidates:
                    nearby = []
                    for value in entries.values():
                        if not isinstance(value, dict):
                            continue
                        try:
                            local_host = str(value.get("local_host") or "").strip()
                            local_port = int(value.get("local_port") or 0)
                            updated = float(value.get("updated", 0.0) or 0.0)
                            expires = float(value.get("expires", 0.0) or 0.0)
                        except Exception:
                            continue
                        if local_host != peer_host:
                            try:
                                ip_local = ipaddress.ip_address(local_host)
                                ip_peer = ipaddress.ip_address(peer_host)
                                if not (ip_local.is_private and ip_peer.is_private):
                                    continue
                            except Exception:
                                continue
                        if expires < now:
                            continue
                        if abs(local_port - peer_port) > 16:
                            continue
                        if (now - updated) > 8.0:
                            continue
                        nearby.append(value)
                    if nearby:
                        nearby.sort(
                            key=lambda item: (
                                abs(int(item.get("local_port") or 0) - peer_port),
                                -float(item.get("updated", 0.0) or 0.0),
                            )
                        )
                        candidates = [nearby[0]]
                candidates = [
                    item for item in candidates
                    if float(item.get("expires", 0.0) or 0.0) >= now
                ]
                if candidates:
                    non_closing = [item for item in candidates if not bool(item.get("closing"))]
                    if non_closing:
                        candidates = non_closing
                if not candidates:
                    await asyncio.sleep(0.05)
                    continue
                candidates.sort(key=lambda item: float(item.get("updated", 0.0) or 0.0), reverse=True)
                item = candidates[0]
                target_host = str(item.get("target_host") or "").strip()
                target_port = int(item.get("target_port") or 0)
                if target_host and target_port > 0:
                    return item
            except (json.JSONDecodeError, PermissionError):
                await asyncio.sleep(0.05)
            except OSError:
                await asyncio.sleep(0.05)
            except Exception:
                await asyncio.sleep(0.05)
        return None

    async def _open_upstream_with_attempts(
        self,
        target_host: str,
        target_port: int,
        route_attempts: List[dict],
        route_scope: str = "",
    ):
        last_error = None
        route_family = self._route_scope_family(route_scope)
        for attempt in route_attempts:
            label = str(attempt.get("label") or attempt.get("kind") or "unknown").strip() or "unknown"
            started = time.monotonic()
            try:
                upstream_reader, upstream_writer, route_label = await open_stream(
                    target_host,
                    int(target_port),
                    timeout=8.0,
                    attempts=[attempt],
                )
                elapsed_ms = int((time.monotonic() - started) * 1000)
                return upstream_reader, upstream_writer, route_label, elapsed_ms
            except Exception as exc:
                last_error = exc
                elapsed_ms = int((time.monotonic() - started) * 1000)
                bad_ttl = 45.0
                if route_family == "telegram":
                    if label == "warp-socks":
                        bad_ttl = 5.0
                    elif label == "opera-http":
                        bad_ttl = 15.0
                    elif label == "direct":
                        bad_ttl = 30.0
                self._bad_route_cache_put(
                    target_host,
                    int(target_port),
                    label,
                    route_scope=route_scope,
                    ttl=bad_ttl,
                )
                egress = str(attempt.get("egress") or "")
                self.log_func(
                    f"[NovaWFP][Proxy] attempt-failed target={target_host}:{target_port} "
                    f"route={label}{'/' + egress if egress == 'tor' else ''} ms={elapsed_ms} error={exc}"
                )
        if last_error is None:
            last_error = OSError("no upstream attempts available")
        raise last_error

    async def _open_verified_upstream_with_attempts(
        self,
        target_host: str,
        target_port: int,
        route_attempts: List[dict],
        initial_data: bytes,
        route_scope: str = "",
        bad_route_all_ports: bool = True,
        telegram_media: bool = False,
        expect_tls_handshake: bool = False,
    ):
        last_error = None
        for attempt in route_attempts:
            label = str(attempt.get("label") or attempt.get("kind") or "unknown").strip() or "unknown"
            started = time.monotonic()
            upstream_writer = None
            try:
                upstream_reader, upstream_writer, route_label, route_open_ms = await self._open_upstream_with_attempts(
                    target_host,
                    int(target_port),
                    [attempt],
                    route_scope=route_scope,
                )
                upstream_writer.write(initial_data)
                await upstream_writer.drain()
                first_timeout = self._effective_first_byte_timeout(attempt, telegram_media=telegram_media)
                try:
                    first_down = await asyncio.wait_for(upstream_reader.read(65536), timeout=first_timeout)
                except asyncio.TimeoutError as exc:
                    if telegram_media and label == "warp-socks":
                        verify_ms = int((time.monotonic() - started) * 1000)
                        self.log_func(
                            f"[NovaWFP][Proxy] verify-soft-timeout target={target_host}:{target_port} "
                            f"route={route_label} ms={verify_ms} wait={first_timeout:.1f}s; continue-bridge"
                        )
                        return upstream_reader, upstream_writer, route_label, route_open_ms, b""
                    raise TimeoutError(f"no first byte in {first_timeout:.1f}s") from exc
                if not first_down:
                    raise OSError("upstream closed before first byte")
                if expect_tls_handshake and not _looks_like_tls_server_handshake(first_down):
                    # Ответ на ClientHello — не ServerHello, а TLS-alert (например 15 03 03 00 02 02 28, 7 байт):
                    # путь «открылся», но соединение мертво. Без этой проверки такой путь считался рабочим.
                    raise OSError(f"first reply is not a TLS handshake: {len(first_down)} bytes {first_down[:7].hex()}")
                verify_ms = int((time.monotonic() - started) * 1000)
                self.log_func(
                    f"[NovaWFP][Proxy] verified target={target_host}:{target_port} route={route_label} "
                    f"open_ms={route_open_ms} verify_ms={verify_ms} first_down={len(first_down)}"
                )
                return upstream_reader, upstream_writer, route_label, route_open_ms, first_down
            except Exception as exc:
                last_error = exc
                elapsed_ms = int((time.monotonic() - started) * 1000)
                self._bad_route_cache_put(
                    target_host,
                    int(target_port),
                    label,
                    route_scope=route_scope,
                    ttl=(12.0 if telegram_media else None),
                    all_ports=bool(bad_route_all_ports),
                )
                self.log_func(
                    f"[NovaWFP][Proxy] verify-failed target={target_host}:{target_port} "
                    f"route={label} ms={elapsed_ms} error={exc}"
                )
                with contextlib.suppress(Exception):
                    if upstream_writer is not None:
                        upstream_writer.close()
                        await upstream_writer.wait_closed()
                continue
        if last_error is None:
            last_error = OSError("no upstream attempts available")
        raise last_error

    async def _read_tls_client_hello(self, reader: asyncio.StreamReader, timeout: float = TLS_HELLO_READ_TIMEOUT) -> bytes:
        """The first TLS record from the client (normally the whole ClientHello), or what came in time.

        Whatever is read is forwarded upstream unchanged, so a short or non-TLS read costs nothing
        but the wait: the caller then simply dials by address as before.
        """
        data = bytearray()
        deadline = time.monotonic() + max(0.05, float(timeout))
        want = 5
        while len(data) < want:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                chunk = await asyncio.wait_for(reader.read(want - len(data)), timeout=max(0.05, remaining))
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            data.extend(chunk)
            if want == 5 and len(data) >= 5:
                if data[0] != 0x16:
                    break
                want = min(TLS_HELLO_MAX_BYTES, 5 + int.from_bytes(bytes(data[3:5]), "big"))
        return bytes(data)

    async def _read_initial_probe(self, reader: asyncio.StreamReader, want: int = 64, timeout: float = TG_INITIAL_PROBE_TIMEOUT) -> bytes:
        data = bytearray()
        deadline = time.monotonic() + max(0.05, float(timeout))
        while len(data) < want:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                chunk = await asyncio.wait_for(reader.read(want - len(data)), timeout=max(0.05, remaining))
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data)

    def _tg_ws_deps_ready(self) -> bool:
        # Этот прокси несёт свой собственный WSS-мост к Worker'у — тот же обход,
        # что и в релее, только для трафика, дошедшего до 17870. При выбранном
        # слоте он обязан молчать: единственная точка, через которую проходят
        # все четыре входа в мост, поэтому проверка стоит здесь, а не в каждом.
        # Прогрев пула на старте тоже висит на этом условии — и правильно:
        # тратить квоту Worker'а на маршрут, которым не пойдут, незачем.
        if _pinned_telegram_egress():
            return False
        return bool(
            TG_WS_BRIDGE_ENABLED
            and TransparentMsgSplitter is not None
            and callable(parse_transparent_init_info)
            and callable(_connect_websocket_target)
            and callable(_target_dc_hint)
            and callable(_likely_media_target)
            and callable(_ws_domains)
        )

    def _tg_ws_bad(self, dc: int, is_media: bool, domain: str, target_ip: str) -> bool:
        key = (int(dc or 0), bool(is_media), str(domain or ""), str(target_ip or ""))
        until = float(self._tg_ws_bad_until.get(key, 0.0) or 0.0)
        if until <= 0:
            return False
        if until <= time.monotonic():
            self._tg_ws_bad_until.pop(key, None)
            return False
        return True

    def _tg_ws_mark_bad(self, dc: int, is_media: bool, domain: str, target_ip: str, ttl: float = 45.0) -> None:
        key = (int(dc or 0), bool(is_media), str(domain or ""), str(target_ip or ""))
        self._tg_ws_bad_until[key] = time.monotonic() + max(5.0, float(ttl))

    def _tg_ws_pool_key(self, dc: int, is_media: bool) -> Tuple[int, bool]:
        return int(dc or 0), bool(is_media)

    async def _tg_ws_close_quietly(self, ws) -> None:
        with contextlib.suppress(Exception):
            await ws.close()

    def _tg_ws_is_alive(self, ws, created_at: float) -> bool:
        if not ws:
            return False
        if (time.monotonic() - float(created_at or 0.0)) > TG_WS_POOL_MAX_AGE:
            return False
        if bool(getattr(ws, "_closed", False)):
            return False
        try:
            transport = getattr(getattr(ws, "writer", None), "transport", None)
            if transport is not None and transport.is_closing():
                return False
        except Exception:
            return False
        return True

    async def _tg_ws_pool_take(self, dc: int, is_media: bool, original_target_ip: str):
        if TG_WS_POOL_SIZE <= 0:
            return None, ""
        key = self._tg_ws_pool_key(dc, is_media)
        bucket = self._tg_ws_pool.setdefault(key, deque())
        now = time.monotonic()
        while bucket:
            ws, created_at, route_label = bucket.popleft()
            if self._tg_ws_is_alive(ws, created_at):
                if not self._tg_ws_should_keep_pooled(route_label):
                    self.log_func(
                        f"[NovaWFP][TGWS] discard-pooled dc={dc} media={bool(is_media)} "
                        f"route={route_label} reason=warp-ready"
                    )
                    await self._tg_ws_close_quietly(ws)
                    continue
                age_ms = int((now - float(created_at or now)) * 1000)
                self._tg_ws_schedule_refill(dc, is_media, original_target_ip)
                return ws, f"{route_label} pooled=1 age_ms={age_ms}"
            await self._tg_ws_close_quietly(ws)
        self._tg_ws_schedule_refill(dc, is_media, original_target_ip)
        return None, ""

    def _tg_ws_schedule_refill(self, dc: int, is_media: bool, original_target_ip: str, delay: float = 0.05) -> None:
        if TG_WS_POOL_SIZE <= 0 or not self._tg_ws_deps_ready():
            return
        dc = int(dc or 0)
        if dc <= 0:
            return
        key = self._tg_ws_pool_key(dc, is_media)
        if key in self._tg_ws_refilling:
            return
        self._tg_ws_refilling.add(key)
        try:
            asyncio.create_task(self._tg_ws_refill(dc, bool(is_media), str(original_target_ip or ""), delay=delay))
        except RuntimeError:
            self._tg_ws_refilling.discard(key)

    async def _tg_ws_refill(self, dc: int, is_media: bool, original_target_ip: str, delay: float = 0.05) -> None:
        key = self._tg_ws_pool_key(dc, is_media)
        try:
            if delay > 0:
                await asyncio.sleep(float(delay))
            bucket = self._tg_ws_pool.setdefault(key, deque())
            kept = deque()
            while bucket:
                ws, created_at, route_label = bucket.popleft()
                if self._tg_ws_is_alive(ws, created_at) and self._tg_ws_should_keep_pooled(route_label):
                    kept.append((ws, created_at, route_label))
                else:
                    await self._tg_ws_close_quietly(ws)
            self._tg_ws_pool[key] = kept
            bucket = self._tg_ws_pool[key]
            needed = max(0, TG_WS_POOL_SIZE - len(bucket))
            for _ in range(needed):
                ws, route_label = await self._open_tg_ws_route_fresh(dc, is_media, original_target_ip)
                if ws is None:
                    break
                bucket.append((ws, time.monotonic(), route_label))
            if bucket:
                self.log_func(f"[NovaWFP][TGWS] pool-ready dc={dc} media={bool(is_media)} size={len(bucket)}")
        finally:
            self._tg_ws_refilling.discard(key)

    async def _open_tg_ws_route_fresh(self, dc: int, is_media: bool, original_target_ip: str):
        dc = int(dc or 0)
        if dc <= 0:
            return None, ""
        redirect_target = TG_WS_REDIRECT_IPS.get(dc)
        if not redirect_target:
            return None, ""
        if self._tg_ws_prefers_cf_first(dc, is_media):
            ws, route_label = await self._open_tg_ws_cf_route(dc, is_media, primary_only=True)
            if ws is not None:
                return ws, route_label
        domains = list(_ws_domains(dc, bool(is_media)) or [])
        ws_attempts = self._build_attempts_for_target(
            redirect_target,
            443,
            preferred_egress=1,
            telegram_media=bool(is_media),
            app_family="telegram",
            route_scope="telegram|egress:1",
        )
        for domain in domains:
            if self._tg_ws_bad(dc, is_media, domain, redirect_target):
                continue
            started = time.monotonic()
            try:
                ws, upstream_label = await _connect_websocket_target(
                    redirect_target,
                    domain,
                    timeout=self._tg_ws_handshake_timeout(is_media),
                    attempts=ws_attempts,
                )
                elapsed_ms = int((time.monotonic() - started) * 1000)
                return ws, f"{domain}@{redirect_target} via {upstream_label} ws_ms={elapsed_ms}"
            except WsHandshakeError as exc:
                ttl = 300.0 if getattr(exc, "is_redirect", False) else 60.0
                self._tg_ws_mark_bad(dc, is_media, domain, redirect_target, ttl=ttl)
                if TG_WS_VERBOSE_FAILURES:
                    self.log_func(
                        f"[NovaWFP][TGWS] ws-failed dc={dc} media={bool(is_media)} "
                        f"domain={domain} target={redirect_target} error={exc}"
                    )
                continue
            except Exception as exc:
                self._tg_ws_mark_bad(dc, is_media, domain, redirect_target, ttl=45.0)
                if TG_WS_VERBOSE_FAILURES:
                    self.log_func(
                        f"[NovaWFP][TGWS] ws-failed dc={dc} media={bool(is_media)} "
                        f"domain={domain} target={redirect_target} error={exc}"
                    )
                continue
        ws, route_label = await self._open_tg_ws_cf_route(dc, is_media)
        if ws is not None:
            return ws, route_label
        return None, ""

    async def _open_tg_ws_route(self, dc: int, is_media: bool, original_target_ip: str):
        ws, route_label = await self._tg_ws_pool_take(dc, is_media, original_target_ip)
        if ws is not None:
            return ws, route_label
        ws, route_label = await self._open_tg_ws_route_fresh(dc, is_media, original_target_ip)
        if ws is not None:
            self._tg_ws_schedule_refill(dc, is_media, original_target_ip)
        return ws, route_label

    async def _normalize_telegram_bootstrap_target(
        self,
        target_host: str,
        target_port: int,
        mtproto_init=None,
    ) -> Tuple[str, int, str, int]:
        host = str(target_host or "").strip()
        port = int(target_port or 0)
        if not host or port != 80 or not self._is_telegram_target(host):
            return host, port, "", 0

        try:
            target_ip = await _resolve_ip(host) if callable(_resolve_ip) else host
        except Exception:
            target_ip = host

        dc_hint = 0
        try:
            dc_hint = int(getattr(mtproto_init, "dc", 0) or 0)
        except Exception:
            dc_hint = 0
        if dc_hint <= 0:
            try:
                dc_hint = int(_target_dc_hint(target_ip, False) or 0)
            except Exception:
                dc_hint = 0

        upgraded_host = str(TG_TCP_FALLBACK_IPS.get(dc_hint) or target_ip or host).strip() or host
        note = f" orig={host}:{port}"
        if dc_hint > 0:
            note = f"{note} dc={dc_hint}"
        if upgraded_host == host:
            note = f"{note} bootstrap=same-host-443"
        else:
            note = f"{note} bootstrap=canonical-443"
        return upgraded_host, 443, note, int(dc_hint or 0)

    def _tg_ws_cf_domains(self, primary_only: bool = False) -> List[str]:
        if primary_only and callable(get_cfproxy_primary_domains):
            return [str(item).strip() for item in get_cfproxy_primary_domains("NOVA_TG_WS_CF_DOMAINS") if str(item).strip()]
        if callable(get_cfproxy_domains):
            return [str(item).strip() for item in get_cfproxy_domains("NOVA_TG_WS_CF_DOMAINS") if str(item).strip()]
        return [str(item).strip() for item in (CFPROXY_DEFAULT_DOMAINS or []) if str(item).strip()]

    def _tg_ws_prefers_cf_first(self, dc: int, is_media: bool) -> bool:
        dc = int(dc or 0)
        if bool(is_media):
            return dc in TG_WS_CF_FIRST_MEDIA_DCS
        return dc in TG_WS_CF_FIRST_DCS

    def _tg_ws_call_safe_disabled(self, dc: int, is_media: bool) -> bool:
        if not bool(is_media):
            return False
        dc = int(dc or 0)
        return dc in TG_WS_CALL_SAFE_MEDIA_DCS

    def _tg_ws_media_passthrough_active(self, dc: int, is_media: bool) -> bool:
        if not bool(is_media):
            return False
        dc = int(dc or 0)
        if dc <= 0:
            return False
        until = float(self._tg_ws_media_passthrough_until.get(dc, 0.0) or 0.0)
        return time.monotonic() < until

    def _tg_ws_note_media_close(self, dc: int, is_media: bool, up: int, down: int, duration_ms: int) -> None:
        if not bool(is_media):
            return
        dc = int(dc or 0)
        if dc <= 0:
            return
        now = time.monotonic()
        suspicious = int(duration_ms or 0) <= TG_WS_MEDIA_FAST_CLOSE_MS and int(down or 0) <= TG_WS_MEDIA_FAST_CLOSE_BYTES
        if suspicious:
            streak = self._tg_ws_media_fail_streak.get(dc)
            if not isinstance(streak, deque):
                streak = deque(maxlen=8)
            streak.append(now)
            while streak and (now - float(streak[0])) > 20.0:
                streak.popleft()
            self._tg_ws_media_fail_streak[dc] = streak
            if len(streak) >= 2:
                self._tg_ws_media_passthrough_until[dc] = now + float(TG_WS_MEDIA_PASSTHROUGH_TTL)
                self._tg_ws_media_fail_streak[dc] = deque(maxlen=8)
                self.log_func(
                    f"[NovaWFP][TGWS] media-call-safe dc={dc} enabled for {int(TG_WS_MEDIA_PASSTHROUGH_TTL)}s "
                    f"(rapid-close down={int(down or 0)} duration_ms={int(duration_ms or 0)}); tcp-path"
                )
            return
        with contextlib.suppress(Exception):
            self._tg_ws_media_fail_streak.pop(dc, None)
        if int(down or 0) > max(4096, TG_WS_MEDIA_FAST_CLOSE_BYTES * 4):
            with contextlib.suppress(Exception):
                self._tg_ws_media_passthrough_until.pop(dc, None)

    @staticmethod
    def _tg_ws_handshake_timeout(is_media: bool) -> float:
        return 6.5 if bool(is_media) else 4.0

    async def _open_tg_ws_cf_route(self, dc: int, is_media: bool, primary_only: bool = False):
        if not TG_WS_CF_FALLBACK_ENABLED:
            return None, ""
        ws_attempts = self._build_attempts_for_target(
            "kws%s.%s" % (int(dc or 0), "nova-app.eu"),
            443,
            preferred_egress=1,
            telegram_media=bool(is_media),
            app_family="telegram",
            route_scope="telegram|egress:1",
        )
        for base_domain in self._tg_ws_cf_domains(primary_only=primary_only):
            candidates = [f"kws{dc}-1.{base_domain}", f"kws{dc}.{base_domain}"] if bool(is_media) else [f"kws{dc}.{base_domain}"]
            for domain in candidates:
                if self._tg_ws_bad(dc, is_media, domain, domain):
                    continue
                started = time.monotonic()
                try:
                    ws, upstream_label = await _connect_websocket_target(
                        domain,
                        domain,
                        timeout=max(3.5, self._tg_ws_handshake_timeout(is_media)),
                        attempts=ws_attempts,
                    )
                    elapsed_ms = int((time.monotonic() - started) * 1000)
                    return ws, f"{domain} via {upstream_label} cf_ws_ms={elapsed_ms}"
                except Exception as exc:
                    self._tg_ws_mark_bad(dc, is_media, domain, domain, ttl=120.0)
                    if TG_WS_VERBOSE_FAILURES:
                        self.log_func(
                            f"[NovaWFP][TGWS] cf-failed dc={dc} media={bool(is_media)} "
                            f"domain={domain} error={exc}"
                        )
                    continue
        return None, ""

    def _schedule_startup_prewarm(self) -> None:
        if not (TG_WS_STARTUP_PREWARM and TG_WS_POOL_SIZE > 0 and self._tg_ws_deps_ready()):
            return
        scheduled = 0
        for index, (dc, is_media) in enumerate(TG_WS_STARTUP_PREWARM_PLAN):
            if self._tg_ws_call_safe_disabled(dc, is_media):
                continue
            target_ip = str(TG_TCP_FALLBACK_IPS.get(int(dc), "") or "")
            if not target_ip:
                continue
            self._tg_ws_schedule_refill(int(dc), bool(is_media), target_ip, delay=0.05 + (0.08 * index))
            scheduled += 1
        if scheduled:
            self.log_func(f"[NovaWFP][TGWS] startup-prewarm scheduled={scheduled}")

    async def _bridge_tg_ws_streams(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        ws,
        splitter,
    ):
        counters = {"up": 0, "down": 0}
        started = time.monotonic()

        async def _client_to_ws():
            try:
                while True:
                    data = await client_reader.read(65536)
                    if not data:
                        if splitter:
                            tail = splitter.flush()
                            for part in tail:
                                await ws.send(part)
                        break
                    counters["up"] += len(data)
                    if splitter:
                        parts = splitter.split(data)
                        for part in parts:
                            await ws.send(part)
                    else:
                        await ws.send(data)
            except (asyncio.CancelledError, asyncio.IncompleteReadError, ConnectionError, OSError):
                return
            finally:
                with contextlib.suppress(Exception):
                    await ws.close()

        async def _ws_to_client():
            try:
                while True:
                    payload = await ws.recv()
                    if payload is None:
                        break
                    if not payload:
                        continue
                    counters["down"] += len(payload)
                    client_writer.write(payload)
                    await client_writer.drain()
            except (asyncio.CancelledError, asyncio.IncompleteReadError, ConnectionError, OSError):
                return
            finally:
                with contextlib.suppress(Exception):
                    client_writer.close()

        tasks = [asyncio.create_task(_client_to_ws()), asyncio.create_task(_ws_to_client())]
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
        for task in done:
            with contextlib.suppress(BaseException):
                await task
        return counters["up"], counters["down"], int((time.monotonic() - started) * 1000)

    async def _try_tg_ws_bridge(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target_host: str,
        target_port: int,
        initial_data: bytes,
        peer_label: str,
    ) -> bool:
        if not self._tg_ws_deps_ready() or len(initial_data) < 64 or int(target_port or 0) not in TELEGRAM_TCP_PORTS:
            return False
        init_info = parse_transparent_init_info(initial_data[:64])
        if init_info is None:
            return False
        try:
            target_ip = await _resolve_ip(target_host) if callable(_resolve_ip) else str(target_host)
        except Exception:
            target_ip = str(target_host)
        try:
            dc_hint = int(getattr(init_info, "dc", 0) or 0) or int(_target_dc_hint(target_ip, bool(getattr(init_info, "is_media", False))) or 0)
        except Exception:
            dc_hint = int(getattr(init_info, "dc", 0) or 0)
        try:
            is_media = bool(getattr(init_info, "is_media", False) or _likely_media_target(target_ip, int(target_port), dc_hint))
        except Exception:
            is_media = bool(getattr(init_info, "is_media", False))
        if self._tg_ws_call_safe_disabled(dc_hint, is_media):
            self.log_func(
                f"[NovaWFP][TGWS] call-safe dc={dc_hint or '?'} media=True "
                f"target={target_ip}:{target_port}; tcp-path"
            )
            return False
        if self._tg_ws_media_passthrough_active(dc_hint, is_media):
            self.log_func(
                f"[NovaWFP][TGWS] media-call-safe-active dc={dc_hint or '?'} "
                f"target={target_ip}:{target_port}; tcp-path"
            )
            return False
        if TG_WS_BRIDGE_MEDIA_ONLY and not is_media:
            self.log_func(
                f"[NovaWFP][TGWS] observed proto={_proto_label(init_info.proto) if callable(_proto_label) else init_info.proto} "
                f"dc={dc_hint or '?'} media=False target={target_ip}:{target_port}; tcp-path"
            )
            return False
        ws, route_label = await self._open_tg_ws_route(dc_hint, is_media, target_ip)
        if ws is None:
            self.log_func(
                f"[NovaWFP][TGWS] no-ws dc={dc_hint or '?'} media={is_media} target={target_ip}:{target_port}; tcp-path"
            )
            return False
        splitter = None
        try:
            splitter = TransparentMsgSplitter(initial_data[:64], init_info.proto)
        except Exception:
            splitter = None
        try:
            await ws.send(initial_data)
        except Exception as exc:
            self._tg_ws_schedule_refill(dc_hint, is_media, target_ip)
            self.log_func(
                f"[NovaWFP][TGWS] init-send-failed dc={dc_hint or '?'} media={is_media} "
                f"route={route_label} error={exc}; tcp-path"
            )
            with contextlib.suppress(Exception):
                await ws.close()
            return False
        proto = _proto_label(init_info.proto) if callable(_proto_label) else str(init_info.proto)
        self.log_func(
            f"[NovaWFP][TGWS] connected={peer_label} proto={proto} dc={dc_hint or '?'} "
            f"media={is_media} route={route_label} target={target_ip}:{target_port}"
        )
        up, down, duration_ms = await self._bridge_tg_ws_streams(reader, writer, ws, splitter)
        self.log_func(
            f"[NovaWFP][TGWS] closed={peer_label} dc={dc_hint or '?'} media={is_media} "
            f"duration_ms={duration_ms} up={up + len(initial_data)} down={down}"
        )
        self._tg_ws_note_media_close(dc_hint, is_media, up + len(initial_data), down, duration_ms)
        return True

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        peer_label = f"{peer[0]}:{peer[1]}" if peer else "?"
        accepted_socket = writer.get_extra_info("socket")
        target_host = None
        target_port = None
        target_note = ""
        context = None
        divert_context = None
        redirect_records = b""
        app_id = ""
        app_family = ""

        try:
            if accepted_socket is not None:
                try:
                    redirect_records = query_redirect_records(accepted_socket)
                except Exception:
                    redirect_records = b""
                try:
                    context = parse_redirect_context(query_redirect_context(accepted_socket))
                except Exception:
                    context = None

            if context is not None:
                target_host, target_port = _format_socket_address(context.OriginalDestination, int(context.IpVersion))
            else:
                divert_context = await self._lookup_divert_context(peer)
                if divert_context:
                    target_host = str(divert_context.get("target_host") or "").strip()
                    target_port = int(divert_context.get("target_port") or 0)
            if not target_host or not target_port:
                fallback = self._fallback_target()
                if fallback:
                    target_host, target_port = fallback

            if not target_host or not target_port:
                self.log_func(f"[NovaWFP][Proxy] {peer_label} no redirect context; closing")
                return

            preferred_egress = 0
            route_scope = ""
            if context is not None:
                preferred_egress = int(context.PreferredEgress)
                app_id = str(context.AppId).split("\x00", 1)[0]
                app_family = self._app_family_from_app_id(app_id)
                if (not app_family) and ("msedgewebview2.exe" in str(app_id or "").replace("/", "\\").lower()):
                    app_family = self._resolve_webview_host_family(int(context.ProcessId))
                    if app_family == "whatsapp":
                        preferred_egress = 1
                    else:
                        app_family = "webview2"
                        preferred_egress = 3
                route_scope = f"{str(app_family or 'generic').strip().lower()}|egress:{int(preferred_egress)}"
            elif divert_context is not None:
                preferred_egress = int(divert_context.get("preferred_egress") or 0)
                app_id = str(divert_context.get("app_id") or "")
                app_family = str(divert_context.get("app_family") or self._app_family_from_app_id(app_id) or "").strip().lower()
                route_scope = f"{str(app_family or 'generic').strip().lower()}|egress:{int(preferred_egress)}"
            initial_data = b""
            first_down = b""
            mtproto_init = None
            bootstrap_dc_hint = 0
            telegram_media_tcp = False
            if self._is_telegram_target(target_host):
                initial_data = await self._read_initial_probe(reader, want=64)
                if self._tg_ws_deps_ready() and len(initial_data) >= 64:
                    try:
                        mtproto_init = parse_transparent_init_info(initial_data[:64])
                    except Exception:
                        mtproto_init = None
                if mtproto_init is not None:
                    try:
                        media_target_ip = await _resolve_ip(target_host) if callable(_resolve_ip) else str(target_host)
                    except Exception:
                        media_target_ip = str(target_host)
                    try:
                        media_dc_hint = int(getattr(mtproto_init, "dc", 0) or 0)
                    except Exception:
                        media_dc_hint = 0
                    if media_dc_hint <= 0:
                        try:
                            media_dc_hint = int(
                                _target_dc_hint(
                                    media_target_ip,
                                    bool(getattr(mtproto_init, "is_media", False)),
                                ) or 0
                            )
                        except Exception:
                            media_dc_hint = 0
                    try:
                        telegram_media_tcp = bool(
                            getattr(mtproto_init, "is_media", False)
                            or _likely_media_target(media_target_ip, int(target_port), media_dc_hint)
                        )
                    except Exception:
                        telegram_media_tcp = bool(getattr(mtproto_init, "is_media", False))
                if initial_data and await self._try_tg_ws_bridge(
                    reader,
                    writer,
                    target_host,
                    int(target_port),
                        initial_data,
                        peer_label,
                ):
                    return
                target_host, target_port, target_note, bootstrap_dc_hint = await self._normalize_telegram_bootstrap_target(
                    target_host,
                    int(target_port),
                    mtproto_init,
                )
                if (
                    "bootstrap=canonical-443" in str(target_note)
                    and int(bootstrap_dc_hint or 0) in TG_WS_CF_FIRST_DCS
                    and not telegram_media_tcp
                ):
                    if _get_app_route_mode("telegram") == "direct":
                        preferred_egress = 3
            dial_host = target_host
            if (not initial_data and int(target_port) == 443
                    and str(app_family or "").strip().lower() in DIAL_BY_SNI_FAMILIES):
                initial_data = await self._read_tls_client_hello(reader)
                sni = _tls_client_hello_sni(initial_data)
                if sni:
                    dial_host = sni
                    target_note = f"{target_note} sni={sni}"
            discord_verify = (
                not initial_data
                and str(app_family or "").strip().lower() == "discord"
                and int(target_port) in DISCORD_VERIFY_PORTS
                and _get_app_route_mode("discord") == "auto"
            )
            if discord_verify:
                initial_data = await self._read_tls_client_hello(reader)
            route_attempts = self._build_attempts_for_target(
                target_host,
                int(target_port),
                preferred_egress,
                telegram_media=telegram_media_tcp,
                app_family=app_family,
                route_scope=route_scope,
            )
            if initial_data and discord_verify:
                upstream_reader, upstream_writer, route_label, route_open_ms, first_down = await self._open_verified_upstream_with_attempts(
                    target_host,
                    int(target_port),
                    route_attempts,
                    initial_data,
                    route_scope=route_scope,
                    bad_route_all_ports=False,
                    expect_tls_handshake=True,
                )
            elif initial_data and telegram_media_tcp:
                upstream_reader, upstream_writer, route_label, route_open_ms, first_down = await self._open_verified_upstream_with_attempts(
                    target_host,
                    int(target_port),
                    route_attempts,
                    initial_data,
                    route_scope=route_scope,
                    bad_route_all_ports=False,
                    telegram_media=True,
                )
            elif initial_data:
                upstream_reader, upstream_writer, route_label, route_open_ms = await self._open_upstream_with_attempts(
                    dial_host,
                    int(target_port),
                    route_attempts,
                    route_scope=route_scope,
                )
                upstream_writer.write(initial_data)
                await upstream_writer.drain()
            else:
                upstream_reader, upstream_writer, route_label, route_open_ms = await self._open_upstream_with_attempts(
                    target_host,
                    int(target_port),
                    route_attempts,
                    route_scope=route_scope,
                )
            self._route_label_cache_put(target_host, int(target_port), route_label, route_scope=route_scope)
            self.log_func(
                f"[NovaWFP][Proxy] accepted={peer_label} target={target_host}:{target_port}{target_note} "
                f"route={route_label} open_ms={route_open_ms}"
            )
            if context is not None:
                self.log_func(
                    f"[NovaWFP][Proxy] context pid={int(context.ProcessId)} ipver={int(context.IpVersion)} "
                    f"proto={int(context.Protocol)} egress={int(context.PreferredEgress)} "
                    f"family={app_family or '-'} app={redact_user_path(app_id)}"
                )
            elif divert_context is not None:
                self.log_func(
                    f"[NovaWFP][Proxy] divert-context pid={int(divert_context.get('process_id') or 0)} "
                    f"egress={int(preferred_egress)} family={app_family or '-'} app={redact_user_path(app_id)}"
                )

            # Redirect records are useful for a direct proxy socket. The current first
            # implementation still routes through warp/opera/direct transport helpers,
            # so the records are only logged and preserved for the next integration step.
            if redirect_records:
                self.log_func(f"[NovaWFP][Proxy] redirect-records={len(redirect_records)} bytes")

            if first_down:
                writer.write(first_down)
                await writer.drain()

            dns_ai_direct = str(route_label) == "direct" and (
                app_family == "dns_ai" or is_dns_ai_endpoint(target_host, int(target_port)))
            stall_info = {}
            sent_bytes, received_bytes, duration_ms = await _bridge_streams(
                reader,
                writer,
                upstream_reader,
                upstream_writer,
                initial_up=len(initial_data),
                initial_down=len(first_down),
                stall_after=DNS_AI_DIRECT_STALL_SECONDS if dns_ai_direct else 0.0,
                stall_info=stall_info,
            )
            if stall_info.get("stalled"):
                # DNS-AI over the direct path: the handshake went through, the requests were swallowed. The
                # next connection of the client (a browser's DoH retries at once) takes a connected VPN (D48).
                self._bad_route_cache_put(target_host, int(target_port), "direct", route_scope=route_scope,
                                          all_ports=True)
                self.log_func(
                    f"[NovaWFP][Proxy] route-stalled target={target_host}:{target_port} route=direct "
                    f"family=dns_ai up={sent_bytes} down={received_bytes}; direct deprioritized for the host"
                )
            self.log_func(
                f"[NovaWFP][Proxy] closed={peer_label} target={target_host}:{target_port}{target_note} route={route_label} "
                f"duration_ms={duration_ms} up={sent_bytes} down={received_bytes}"
            )
            self._remember_route_outcome(
                target_host,
                int(target_port),
                route_scope,
                sent_bytes,
                received_bytes,
                duration_ms,
            )
            if (
                app_family == "games"
                and str(route_label) == "direct"
                and sent_bytes > 0
                and received_bytes == 0
                and duration_ms >= ROUTE_DEAD_MIN_MS
            ):
                # Games/Auto now starts bulk HTTP on the direct path because it
                # is much faster. If the provider cuts that path the request
                # goes out and nothing ever comes back, which no connect-time
                # attempt loop can see. Remember it per host so the next patch
                # object takes WARP instead - that is what makes Auto flexible
                # rather than a fixed choice between fast and working.
                self._bad_route_cache_put(
                    target_host,
                    int(target_port),
                    "direct",
                    route_scope=route_scope,
                    all_ports=True,
                )
                self.log_func(
                    f"[NovaWFP][Proxy] games-direct-cut target={target_host}:{target_port} "
                    f"up={sent_bytes} down=0 after {duration_ms} ms; host moved to WARP"
                )
            if (
                self._is_telegram_target(target_host)
                and str(route_label) in {"warp-socks", "opera-http"}
                and sent_bytes > 0
                and received_bytes == 0
            ):
                stall_ms = 7000 if telegram_media_tcp else 2800
                if duration_ms >= stall_ms:
                    if str(route_label) == "warp-socks":
                        self.log_func(
                            f"[NovaWFP][Proxy] route-stalled-observed target={target_host}:{target_port} "
                            f"route={route_label}; kept-primary for Telegram"
                        )
                    else:
                        self._bad_route_cache_put(
                            target_host,
                            int(target_port),
                            route_label,
                            route_scope=route_scope,
                            ttl=(12.0 if telegram_media_tcp else None),
                            all_ports=(not telegram_media_tcp),
                        )
                        scope = "target" if telegram_media_tcp else "host"
                        self.log_func(
                            f"[NovaWFP][Proxy] route-stalled target={target_host}:{target_port} "
                            f"route={route_label}; temporarily deprioritized for {scope}"
                        )
        except Exception as exc:
            self.log_func(f"[NovaWFP][Proxy] {peer_label} failed: {exc}")
        finally:
            with contextlib.suppress(Exception):
                writer.close()
                await writer.wait_closed()

    async def _warp_keepalive_loop(self):
        self.log_func("[NovaWFP][Proxy] Warp Keepalive Loop started")
        while not self.stop_event.is_set():
            try:
                await asyncio.sleep(15.0)
                if self._warp_socks_available():
                    attempt = self._attempt_by_label("warp-socks") or {}
                    if attempt.get("kind") != "socks5" or attempt.get("egress") == "tor":
                        continue
                    socks_port = int(attempt.get("port") or 1370)
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection("127.0.0.1", socks_port),
                        timeout=1.5
                    )
                    writer.write(b"\x05\x01\x00")
                    await writer.drain()
                    resp = await asyncio.wait_for(reader.read(2), timeout=1.0)
                    if resp == b"\x05\x00":
                        writer.write(b"\x05\x01\x00\x01\x01\x01\x01\x01\x00\x35")
                        await writer.drain()
                        await asyncio.wait_for(reader.read(10), timeout=1.0)
                    writer.close()
                    await writer.wait_closed()
            except Exception:
                pass

    async def run(self):
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)
        ipv6_server = None
        if self.host == "0.0.0.0" and socket.has_ipv6:
            try:
                ipv6_server = await asyncio.start_server(self._handle_client, "::", self.port, family=socket.AF_INET6)
            except OSError as error:
                self.log_func(f"[DNS-AI] IPv6-прокси недоступен: {error}")
        self.log_func(f"[NovaWFP][Proxy] listening on {self.host}:{self.port}")
        self._schedule_startup_prewarm()
        unlisted_server = None
        if _unlisted is not None and _unlisted.unlisted_proxy_enabled():
            try:
                self._unlisted = UnlistedConnectProxy(self)
                unlisted_server = await asyncio.start_server(self._unlisted.handle, "127.0.0.1", UNLISTED_PROXY_PORT)
                self.log_func(f"[NovaWFP][Unlisted] decision proxy listening on 127.0.0.1:{UNLISTED_PROXY_PORT}")
            except OSError as error:
                unlisted_server = None
                self.log_func(f"[NovaWFP][Unlisted] port {UNLISTED_PROXY_PORT} unavailable: {error}")
        async with contextlib.AsyncExitStack() as servers:
            await servers.enter_async_context(self.server)
            if unlisted_server is not None:
                await servers.enter_async_context(unlisted_server)
            if ipv6_server is not None:
                await servers.enter_async_context(ipv6_server)
            serve_task = asyncio.create_task(self.server.serve_forever())
            stop_task = asyncio.create_task(self.stop_event.wait())
            keepalive_task = asyncio.create_task(self._warp_keepalive_loop())
            done, pending = await asyncio.wait({serve_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)
            keepalive_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await keepalive_task
            for task in pending:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
            if stop_task in done:
                self.server.close()
                await self.server.wait_closed()
            if serve_task in done:
                with contextlib.suppress(Exception):
                    await serve_task
class UnlistedConnectProxy:
    """CONNECT front end of the hedged direct -> main -> second race (resources/nova_unlisted_route.py, D75)."""

    def __init__(self, owner):
        self.owner = owner
        self.log = owner.log_func
        self.syn_dead = _unlisted.SynDeadCache()
        self.health = _unlisted.DirectHealth()
        self.memory = _unlisted.HostMemory()
        self.observed = _unlisted.ObservedStore(str(_data_path("temp", "unlisted-observed.json")))
        self.timings = _unlisted.Timings()
        self._active = 0
        self._stats = {"direct": 0, "vpn": 0, "failed": 0}
        self._stats_logged = time.monotonic()

    def _vpn_labels(self):
        """main then second, only slots whose measured exit is outside RU/BY (D43/D68); never `direct`."""
        if _vpn_slots is None:
            return []
        try:
            state = _egress_state()
            return [{"primary": "warp-socks", "secondary": "opera-http"}[slot]
                    for slot in _vpn_slots.ai_apps_auto_slots_from_state(state)]
        except Exception as exc:
            self.log(f"[NovaWFP][Unlisted] labels: {exc}")
            return []

    async def _direct_dial(self, host, port, phase):
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout=3.0)
        except Exception as exc:
            raise _unlisted.PathError("dns", str(exc)[:40])
        infos = sorted(infos, key=lambda item: 0 if item[0] == socket.AF_INET else 1)
        if not infos:
            raise _unlisted.PathError("dns", "no address")
        ip = infos[0][4][0]
        phase.ip = ip
        if self.syn_dead.dead(ip):
            phase.hedge_now = True
        try:
            reader, writer = await asyncio.open_connection(ip, port)
        except OSError as exc:
            self.syn_dead.note(ip)
            raise _unlisted.PathError("tcp", str(exc)[:40])
        self.health.ok()
        self.syn_dead.alive(ip)
        return reader, writer

    async def _vpn_dial(self, label, host, port):
        attempt = NovaWfpTcpProxy._attempt_by_label(label)
        if not attempt:
            raise OSError(f"no attempt for {label}")
        reader, writer, _route = await open_stream(host, int(port), timeout=self.timings.vpn_dial_cap, attempts=[attempt])
        return reader, writer

    async def handle(self, reader, writer):
        if self._active >= UNLISTED_MAX_CONNECTIONS:
            with contextlib.suppress(Exception):
                writer.write(b"HTTP/1.1 503 Busy\r\nConnection: close\r\n\r\n")
                await writer.drain()
            writer.close()
            return
        self._active += 1
        up_writer = None
        try:
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=UNLISTED_HEAD_TIMEOUT)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, OSError):
                return
            target = _unlisted.parse_connect(head)
            if target is None:
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            host, port = target
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            hello = await self.owner._read_tls_client_hello(reader)
            labels = self._vpn_labels()
            if _unlisted._is_ip_literal(host) or host.endswith((".local", ".lan", ".internal", ".home", ".home.arpa", ".localdomain")):
                labels = []  # local-network and IP literals stay direct-only; unlisted .ru/.su hedge to VPN when direct fails (explicit Russian excludes stay DIRECT via list/exclude.txt)
            prefer_vpn = bool(labels) and self.memory.get(host) == "vpn"
            result = None
            try:
                result = await _unlisted.race(
                    host, port, hello, direct_dial=self._direct_dial, vpn_labels=labels, vpn_dial=self._vpn_dial,
                    timings=self.timings, prefer_vpn=prefer_vpn)
            except _unlisted.RaceFailed as failure:
                if prefer_vpn:
                    self.memory.forget(host)
                    with contextlib.suppress(_unlisted.RaceFailed):
                        result = await _unlisted.race(
                            host, port, hello, direct_dial=self._direct_dial, vpn_labels=labels,
                            vpn_dial=self._vpn_dial, timings=self.timings, prefer_vpn=False)
                if result is None:
                    self._stats["failed"] += 1
                    self.log(f"[NovaWFP][Unlisted] failed {host}:{port} direct={failure.direct_why} vpn={failure.vpn_why}")
                    return
            up_writer = result.writer
            self._note(host, port, result, bool(labels))
            writer.write(result.first)
            await writer.drain()
            await _bridge_streams(reader, writer, result.reader, result.writer,
                                  initial_up=len(hello), initial_down=len(result.first))
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        except Exception as exc:
            self.log(f"[NovaWFP][Unlisted] handler: {type(exc).__name__}: {exc}")
        finally:
            self._active -= 1
            for stream in (writer, up_writer):
                if stream is not None:
                    with contextlib.suppress(Exception):
                        stream.close()

    def _note(self, host, port, result, had_vpn):
        self._stats[result.route] += 1
        obs = _unlisted.observation_for(result, self.health.fresh()) if (had_vpn or result.route == "direct") else None
        if obs is not None:
            route, why = obs
            self.memory.note(host, route)
            self.observed.add(host, route, why)
            if not self.observed.flush():
                # throttled: flush once the window is over, or a lone observation would wait for the next visit
                asyncio.get_running_loop().call_later(_unlisted.OBSERVED_FLUSH_GAP_SEC + 0.2, self.observed.flush)
        if result.route == "vpn" or result.ms >= 700:
            self.log(
                f"[NovaWFP][Unlisted] {host}:{port} route={result.route}"
                f"{'/' + result.label if result.route == 'vpn' else ''} ms={result.ms} "
                f"direct_why={result.direct_why or '-'} ip={result.direct_ip or '-'}")
        now = time.monotonic()
        if now - self._stats_logged >= 300.0:
            self._stats_logged = now
            self.log(f"[NovaWFP][Unlisted] stats {self._stats}")


def _default_log_file() -> Path:
    return _data_path("temp", "NovaWfpTcpProxy.log")


def _configure_file_logging(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        handlers=[logging.FileHandler(path, mode="w", encoding="utf-8")],
    )
    return path


def _parse_args():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--host", default=os.environ.get("NOVA_WFP_PROXY_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("NOVA_WFP_PROXY_PORT", "17870")))
    parser.add_argument("--log", default=os.environ.get("NOVA_WFP_PROXY_LOG") or str(_default_log_file()))
    return parser.parse_args()


async def _main_async(host: str, port: int):
    proxy = NovaWfpTcpProxy(host=host, port=port)
    await proxy.run()


def main() -> int:
    args = _parse_args()
    log_path = _configure_file_logging(Path(args.log))
    LOG.info("[NovaWFP][Proxy] starting")
    LOG.info(f"[NovaWFP][Proxy] log={log_path}")
    LOG.info(f"[NovaWFP][Proxy] bind={args.host}:{args.port}")
    try:
        asyncio.run(_main_async(str(args.host), int(args.port)))
        return 0
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
