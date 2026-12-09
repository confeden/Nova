import argparse
import collections
import contextlib
import ctypes
from ctypes import wintypes
import ipaddress
import json
import os
import socket
import sys
import threading
import time
import traceback

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.dirname(BASE_DIR)
# resources/ - каталог собственных модулей Nova. В установленной программе
# BASE_DIR сам и есть этот каталог, поэтому лишний кандидат просто не
# существует и пропускается; при запуске из исходников именно он их и находит.
for _path in (os.path.join(BASE_DIR, "resources"), BASE_DIR, APP_DIR):
    if _path and _path not in sys.path:
        sys.path.insert(0, _path)

from nova_routing_profiles import match_app_by_process_path, dns_ai_route_state, is_dns_ai_endpoint
from nova_transport_plans import _get_app_route_mode

# Лог пишется удержанным handle с потолком по размеру: open+close на каждую
# строку стоил 228 мкс против 3.8 мкс, а ротации не было вовсе.
try:
    from nova_temp_log import CappedLog
except Exception:  # модуль не доехал — лучше писать по-старому, чем не писать
    CappedLog = None


# `temp/` надо считать опубликованным: его прикладывают к отчётам о проблеме, а
# имя пользователя Windows внутри пути программы опознаёт человека.
try:
    from nova_privacy import redact_user_path
except Exception:  # модуль не найден — полный путь лучше, чем упавший помощник
    def redact_user_path(value):
        return value



WINDIVERT_LAYER_NETWORK = 0
WINDIVERT_LAYER_FLOW = 2
WINDIVERT_LAYER_SOCKET = 3

WINDIVERT_EVENT_FLOW_ESTABLISHED = 1
WINDIVERT_EVENT_FLOW_DELETED = 2
WINDIVERT_EVENT_SOCKET_BIND = 3
WINDIVERT_EVENT_SOCKET_CONNECT = 4

WINDIVERT_FLAG_SNIFF = 1
WINDIVERT_FLAG_RECV_ONLY = 4

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_COMMAND_LINE_INFORMATION = 60
MAX_PATH = 32768
INET6_ADDRSTRLEN = 64
ERROR_OPERATION_ABORTED = 995
ERROR_INVALID_HANDLE = 6
ERROR_NO_DATA = 232
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_NAME = 123
NO_ERROR = 0

IPPROTO_TCP = 6
IPPROTO_UDP = 17
NETWORK_CAPTURE_SIZE = 0xFFFF
MAP_TTL_SECONDS = 300.0
MAP_REMOVE_GRACE_SECONDS = 20.0
WINDIVERT_REDIRECT_NETWORK_PRIORITY = -1190

# Loopback to 127.0.0.0/8 and ::1 is never rewritten here: a redirect goes to the LAN address
# (see _as_local_proxy_inbound) and only global destinations are taken. Leaving it in the filter
# put every browser<->1370/1371 byte and every watchdog probe of those ports through this Python
# loop; under a bulk download (Steam) its queue made a loopback connect miss the watchdog's 0.6 s,
# which read as «порт 1370 закрыт» / «порт 1371 недоступен» on live tunnels. The ternary form is
# what WinDivertHelperCompileFilter accepts; `not (...)` around a field test does not compile.
NETWORK_FILTER = (
    "outbound and (tcp or udp) and not impostor and "
    "(ipv6 ? ipv6.DstAddr != ::1 : (ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255))"
)
WINDIVERT_REDIRECT_EVENT_PRIORITY = 1191
WINDIVERT_FLAG_OUTBOUND_BIT = 1 << 17
WINDIVERT_FLAG_LOOPBACK_BIT = 1 << 18

TCP_FLAG_SYN = 0x02
TCP_FLAG_ACK = 0x10
REDIRECTED_FLOW_TTL_SECONDS = 900.0
REDIRECT_SWEEP_INTERVAL_SECONDS = 30.0

# Ports the static ip/games.txt fallback may claim without process metadata.
# 80/443 is the patch/update CDN; 12995 and 20481 are Path of Exile's login and
# game protocol ports. The list is IP-scoped to GGG's Cloudflare front, so no
# other application can be caught by these ports. They are here and not left to
# the process-aware path because that path loses a race on a process's very
# first connection - which is exactly the login connection.
GAMES_STATIC_FALLBACK_PORTS = (80, 443, 12995, 20481)

APP_FAMILY = {
    "Discord": "discord",
    "Telegram": "telegram",
    "WhatsApp": "whatsapp",
    "Games": "games",
    "GamesDirect": "games-steam-direct",
    "OBS": "obs",
    "Spotify": "spotify",
    "AI Apps": "ai_apps",
    "DNS-AI": "dns_ai",
}


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", wintypes.LPWSTR),
    ]

_ROUTE_MODE_CACHE = {"ts": 0.0, "modes": {}}

PREFERRED_EGRESS = {
    "discord": 1,   # WARP
    "telegram": 1,  # WARP
    "whatsapp": 1,  # WARP
    "games": 1,     # WARP
    "games-steam-direct": 3,
    "spotify": 2,   # the secondary slot, the «Spotify» row defaults to «Доп.»
    "ai_apps": 2,   # the secondary slot, the «ИИ-приложения» row defaults to «Доп.»
}

_TELEGRAM_IPV6_NETWORKS = [
    ipaddress.ip_network("2001:067c:04e8:f000::/52"),
    ipaddress.ip_network("2001:0b28:f23d:f000::/52"),
    ipaddress.ip_network("2001:0b28:f23f:f000::/52"),
]

# Пути из которых программы будут идти напрямую
def load_bypass_folders(filename="bypass_folders.txt"):
    if not os.path.exists(filename):
        return []
    
    folders = []
    with open(filename, "r", encoding="utf-8") as f:
        for line in f:
            cleaned = line.strip().lower() # Убираем пробелы и перенос строки, приводим к нижнему регистру
            if cleaned:
                # Если пользователь скопировал путь целиком (например, "C:\Program Files\Steam")
                # избавляемся от буквы диска, чтобы поиск "папка в пути" работал корректно
                if ":" in cleaned:
                    cleaned = cleaned.split(":", 1)[1]
                
                # Гарантируем, что путь начинается и заканчивается обратным слешем
                # Это защитит от ложных срабатываний (например, чтобы папка "\steam\" не сработала на "\steam_games\")
                if not cleaned.startswith("\\"):
                    cleaned = "\\" + cleaned
                if not cleaned.endswith("\\"):
                    cleaned = cleaned + "\\"
                    
                folders.append(cleaned)
    return folders

BYPASS_DIRECT_FOLDERS = load_bypass_folders()
# Голосовые узлы Discord (*.discord.media) — единственные имена Discord с AAAA; адрес это IPv6-зеркало
# диапазона Cloudflare 162.159.0.0/16 (0xa29f = 162.159), отведённого Discord. Живой замер 2026-11-13:
# по IPv6 управляющий WebSocket голоса (:8443) сбрасывается RST через ~50 с, по IPv4 держится 260 с и
# дольше; клиент выбирал IPv6 первым и каждые ~2 мин терял голос (Heartbeat ACK timeout -> RESUME).
# Как и Telegram: IPv6 к этому префиксу дропается, клиент сразу уходит на IPv4.
_DISCORD_IPV6_NETWORKS = [
    ipaddress.ip_network("2606:4700:7::/48"),
]
_DROPPED_IPV6_NETWORKS = _TELEGRAM_IPV6_NETWORKS + _DISCORD_IPV6_NETWORKS


def _data_file(*parts):
    """Файл данных верхнего уровня (`ip/`, `list/`, `temp/`) — не рядом с модулем.

    `BASE_DIR` — каталог на уровень выше `NovaDivert/`. В исходниках это корень
    репозитория, где `ip/` лежит рядом, и всё сходится. В установленной
    программе тот же расчёт даёт `{app}\\resources` (NovaInstaller.iss:79), а
    списки установщик кладёт в `{app}` (:72) — каталога `{app}\\resources\\ip`
    не существует.

    Цена промаха измерена на чужой машине: `_load_ip_networks` возвращал `[]`,
    `_is_telegram_target` отвечал False на 149.154.167.51 — адрес DC2 — и ВЕСЬ
    трафик Telegram считался нетелеграмовским. До 1.36 его на этом месте просто
    дропали; в 1.36 он уходит в общий прокси мимо релея. В счётчиках это видно
    как `telegram_offlist_tcp` == `redirected_tcp`.
    """
    for root in (BASE_DIR, APP_DIR):
        if not root:
            continue
        candidate = os.path.join(root, *parts)
        if os.path.exists(candidate):
            return candidate
    return os.path.join(BASE_DIR, *parts)


def _load_ip_networks(path):
    nets = []
    try:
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


def _env_bool(name, default=False):
    raw = os.environ.get(str(name), None)
    if raw is None:
        return bool(default)
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def _current_route_mode_for_app(app):
    now = time.time()
    try:
        cached_ts = float(_ROUTE_MODE_CACHE.get("ts") or 0.0)
        cached_modes = _ROUTE_MODE_CACHE.get("modes") or {}
        app_key = str(APP_FAMILY.get(str(app or "").strip(), "") or "").strip().lower()
        if not app_key:
            return "auto"
        if cached_modes and (now - cached_ts) <= 1.0:
            return str(cached_modes.get(app_key) or "auto").strip().lower()
        refreshed = {}
        for family_key in set(APP_FAMILY.values()):
            try:
                refreshed[family_key] = str(_get_app_route_mode(family_key) or "auto").strip().lower()
            except Exception:
                refreshed[family_key] = "auto"
        _ROUTE_MODE_CACHE["ts"] = now
        _ROUTE_MODE_CACHE["modes"] = refreshed
        return str(refreshed.get(app_key) or "auto").strip().lower()
    except Exception:
        return "auto"


def _is_novagram_exe(exe):
    """True for NovaGram.exe (the Telegram client that ships its own relay), by the process image path."""
    return str(exe or "").replace("/", "\\").rstrip("\\").lower().endswith("\\novagram.exe")


def _app_redirect_enabled(app):
    route_mode = _current_route_mode_for_app(app)
    if route_mode == "direct":
        return False
    if app == "Telegram":
        # Release-safe default: Telegram/AyuGram TCP must be handled by the
        # signed WinDivert backend because sing-box is no longer used as the
        # default fallback. Set NOVA_WINDIVERT_TELEGRAM=0 only for diagnostics.
        return _env_bool("NOVA_WINDIVERT_TELEGRAM", True)
    if app == "WhatsApp":
        return _env_bool("NOVA_WINDIVERT_WHATSAPP", True)
    if app == "Discord":
        return _env_bool("NOVA_WINDIVERT_DISCORD", True)
    return True


def _app_udp_redirect_enabled(app):
    route_mode = _current_route_mode_for_app(app)
    if route_mode == "direct":
        return False
    if app == "Telegram":
        return _env_bool("NOVA_WINDIVERT_TELEGRAM_UDP", True)
    if app == "WhatsApp":
        return _env_bool("NOVA_WINDIVERT_WHATSAPP_UDP", True)
    if app == "Discord":
        return _env_bool("NOVA_WINDIVERT_DISCORD_UDP", True)
    return False


EVENT_LABELS = {
    WINDIVERT_EVENT_FLOW_ESTABLISHED: "flow-established",
    WINDIVERT_EVENT_FLOW_DELETED: "flow-deleted",
    WINDIVERT_EVENT_SOCKET_BIND: "socket-bind",
    WINDIVERT_EVENT_SOCKET_CONNECT: "socket-connect",
}


class WINDIVERT_DATA_FLOW(ctypes.Structure):
    _fields_ = [
        ("Endpoint", ctypes.c_uint64),
        ("ParentEndpoint", ctypes.c_uint64),
        ("ProcessId", ctypes.c_uint32),
        ("LocalAddr", ctypes.c_uint32 * 4),
        ("RemoteAddr", ctypes.c_uint32 * 4),
        ("LocalPort", ctypes.c_uint16),
        ("RemotePort", ctypes.c_uint16),
        ("Protocol", ctypes.c_uint8),
    ]


class WINDIVERT_DATA_SOCKET(ctypes.Structure):
    _fields_ = [
        ("Endpoint", ctypes.c_uint64),
        ("ParentEndpoint", ctypes.c_uint64),
        ("ProcessId", ctypes.c_uint32),
        ("LocalAddr", ctypes.c_uint32 * 4),
        ("RemoteAddr", ctypes.c_uint32 * 4),
        ("LocalPort", ctypes.c_uint16),
        ("RemotePort", ctypes.c_uint16),
        ("Protocol", ctypes.c_uint8),
    ]


class WINDIVERT_DATA_NETWORK(ctypes.Structure):
    _fields_ = [
        ("IfIdx", ctypes.c_uint32),
        ("SubIfIdx", ctypes.c_uint32),
    ]


class WINDIVERT_ADDRESS_UNION(ctypes.Union):
    _fields_ = [
        ("Network", WINDIVERT_DATA_NETWORK),
        ("Flow", WINDIVERT_DATA_FLOW),
        ("Socket", WINDIVERT_DATA_SOCKET),
    ]


class WINDIVERT_ADDRESS(ctypes.Structure):
    _anonymous_ = ("Data",)
    _fields_ = [
        ("Timestamp", ctypes.c_int64),
        ("Flags", ctypes.c_uint64),
        ("Data", WINDIVERT_ADDRESS_UNION),
    ]

    @property
    def event(self):
        return int((self.Flags >> 8) & 0xFF)

    @property
    def outbound(self):
        return bool((self.Flags >> 17) & 0x1)

    def set_outbound(self, value):
        if value:
            self.Flags = int(self.Flags) | WINDIVERT_FLAG_OUTBOUND_BIT
        else:
            self.Flags = int(self.Flags) & ~WINDIVERT_FLAG_OUTBOUND_BIT

    def set_loopback(self, value):
        if value:
            self.Flags = int(self.Flags) | WINDIVERT_FLAG_LOOPBACK_BIT
        else:
            self.Flags = int(self.Flags) & ~WINDIVERT_FLAG_LOOPBACK_BIT


def _clone_address(addr):
    cloned = WINDIVERT_ADDRESS()
    ctypes.memmove(ctypes.byref(cloned), ctypes.byref(addr), ctypes.sizeof(WINDIVERT_ADDRESS))
    return cloned


def _as_inbound_address(addr):
    # WinDivert inject direction is controlled by WINDIVERT_ADDRESS.Outbound,
    # not by packet IPs. Local transparent proxy traffic must be injected into
    # the inbound path so Windows delivers it to the listening socket/client.
    cloned = _clone_address(addr)
    cloned.set_outbound(False)
    return cloned


_BEST_INTERFACE_CACHE = {}
_BEST_INTERFACE_LOCK = threading.Lock()


def _best_interface_index(ipv4):
    ip_text = str(ipv4 or "").strip()
    if not ip_text:
        return 0
    with _BEST_INTERFACE_LOCK:
        cached = _BEST_INTERFACE_CACHE.get(ip_text)
        if cached is not None:
            return int(cached)
    try:
        dest = int.from_bytes(socket.inet_aton(ip_text), "little")
        index = ctypes.c_uint32(0)
        rc = ctypes.windll.iphlpapi.GetBestInterface(ctypes.c_uint32(dest), ctypes.byref(index))
        value = int(index.value) if int(rc) == NO_ERROR else 0
    except Exception:
        value = 0
    with _BEST_INTERFACE_LOCK:
        _BEST_INTERFACE_CACHE[ip_text] = value
    return value


def _as_inbound_for_remote(addr, remote_ip):
    cloned = _as_inbound_address(addr)
    if_idx = _best_interface_index(remote_ip)
    if if_idx > 0:
        with contextlib.suppress(Exception):
            cloned.Network.IfIdx = int(if_idx)
            cloned.Network.SubIfIdx = 0
    return cloned

def _as_outbound_for_remote(addr, remote_ip):
    """
    Minimal patch: reinject as outbound (toward remote) for remote-directed traffic.
    This complements _as_inbound_for_remote by flipping the direction bit and
    preserving interface selection for the path back to the remote.
    """
    cloned = _clone_address(addr)
    # Mark as outbound so WinDivert reinjects toward the remote endpoint
    cloned.set_outbound(True)
    if_idx = _best_interface_index(remote_ip)
    if if_idx > 0:
        with contextlib.suppress(Exception):
            cloned.Network.IfIdx = int(if_idx)
            cloned.Network.SubIfIdx = 0
    return cloned


def _as_local_proxy_inbound(addr):
    # The destination was rewritten to this host's listening address, so the
    # packet must enter the inbound stack. Reinjecting it as outbound sends the
    # SYN back toward the physical gateway and the local proxy never accepts it.
    cloned = _as_inbound_address(addr)
    # Destination remains this host's LAN address, not 127.0.0.1.
    cloned.set_loopback(False)
    return cloned


class WinDivertApi:
    def __init__(self, bin_dir):
        dll_path = os.path.join(bin_dir, "WinDivert.dll")
        if not os.path.exists(dll_path):
            raise FileNotFoundError(dll_path)
        if hasattr(os, "add_dll_directory"):
            with contextlib.suppress(Exception):
                os.add_dll_directory(bin_dir)
        self.dll = ctypes.WinDLL(dll_path, use_last_error=True)
        self._configure()

    def _configure(self):
        self.dll.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_uint, ctypes.c_int16, ctypes.c_uint64]
        self.dll.WinDivertOpen.restype = wintypes.HANDLE
        self.dll.WinDivertRecv.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(WINDIVERT_ADDRESS),
        ]
        self.dll.WinDivertRecv.restype = wintypes.BOOL
        self.dll.WinDivertSend.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(ctypes.c_uint),
            ctypes.POINTER(WINDIVERT_ADDRESS),
        ]
        self.dll.WinDivertSend.restype = wintypes.BOOL
        self.dll.WinDivertShutdown.argtypes = [wintypes.HANDLE, ctypes.c_uint]
        self.dll.WinDivertShutdown.restype = wintypes.BOOL
        self.dll.WinDivertClose.argtypes = [wintypes.HANDLE]
        self.dll.WinDivertClose.restype = wintypes.BOOL
        self.dll.WinDivertHelperCalcChecksums.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.POINTER(WINDIVERT_ADDRESS),
            ctypes.c_uint64,
        ]
        self.dll.WinDivertHelperCalcChecksums.restype = wintypes.BOOL
        self.dll.WinDivertHelperFormatIPv6Address.argtypes = [
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        self.dll.WinDivertHelperFormatIPv6Address.restype = wintypes.BOOL

    def open(self, filter_text, layer, priority, flags):
        ctypes.set_last_error(0)
        handle = self.dll.WinDivertOpen(filter_text.encode("ascii"), layer, priority, flags)
        if handle in (None, 0, ctypes.c_void_p(-1).value):
            err = ctypes.get_last_error() or ctypes.windll.kernel32.GetLastError()
            raise ctypes.WinError(err)
        return handle

    def recv(self, handle, packet_size=0):
        addr = WINDIVERT_ADDRESS()
        recv_len = ctypes.c_uint(0)
        packet = None
        packet_ptr = None
        if int(packet_size or 0) > 0:
            packet = ctypes.create_string_buffer(int(packet_size))
            packet_ptr = ctypes.cast(packet, ctypes.c_void_p)
        ctypes.set_last_error(0)
        ok = self.dll.WinDivertRecv(
            handle,
            packet_ptr,
            int(packet_size or 0),
            ctypes.byref(recv_len),
            ctypes.byref(addr),
        )
        if not ok:
            err = ctypes.get_last_error() or ctypes.windll.kernel32.GetLastError()
            raise ctypes.WinError(err)
        if packet is None:
            return addr, b""
        return addr, packet.raw[: recv_len.value]

    def send(self, handle, packet, addr, recalc=True):
        data = bytes(packet or b"")
        if not data:
            return 0
        buf = ctypes.create_string_buffer(data, len(data))
        if recalc:
            with contextlib.suppress(Exception):
                self.dll.WinDivertHelperCalcChecksums(buf, len(data), ctypes.byref(addr), 0)
        send_len = ctypes.c_uint(0)
        ctypes.set_last_error(0)
        ok = self.dll.WinDivertSend(handle, ctypes.cast(buf, ctypes.c_void_p), len(data), ctypes.byref(send_len), ctypes.byref(addr))
        if not ok:
            err = ctypes.get_last_error() or ctypes.windll.kernel32.GetLastError()
            raise ctypes.WinError(err)
        return int(send_len.value)

    def shutdown(self, handle):
        with contextlib.suppress(Exception):
            self.dll.WinDivertShutdown(handle, 1)

    def close(self, handle):
        with contextlib.suppress(Exception):
            self.dll.WinDivertClose(handle)

    def format_ipv6(self, words):
        buf = ctypes.create_string_buffer(INET6_ADDRSTRLEN)
        self.dll.WinDivertHelperFormatIPv6Address(ctypes.cast(words, ctypes.POINTER(ctypes.c_uint32)), buf, len(buf))
        text = buf.value.decode("ascii", errors="ignore").strip() or "::"
        with contextlib.suppress(Exception):
            parsed = ipaddress.IPv6Address(text)
            if parsed.ipv4_mapped:
                return str(parsed.ipv4_mapped)
        return text


class ProcessResolver:
    def __init__(self, ttl=30.0):
        self.ttl = max(5.0, float(ttl or 30.0))
        self._cache = {}
        self._lock = threading.Lock()
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        self._kernel32.OpenProcess.restype = wintypes.HANDLE
        self._kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self._kernel32.CloseHandle.restype = wintypes.BOOL
        self._kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self._kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        self._ntdll = ctypes.WinDLL("ntdll")
        self._ntdll.NtQueryInformationProcess.argtypes = [
            wintypes.HANDLE,
            wintypes.ULONG,
            wintypes.LPVOID,
            wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG),
        ]
        self._ntdll.NtQueryInformationProcess.restype = wintypes.LONG

    def resolve(self, pid):
        pid = int(pid or 0)
        if pid <= 0:
            return "", None
        now = time.time()
        with self._lock:
            cached = self._cache.get(pid)
            if cached and now - cached["ts"] <= self.ttl:
                return cached["path"], cached["app"]
        path = self._query_image_path(pid)
        app = match_app_by_process_path(path) if path else None
        # Классификация уже сделана по полному пути; дальше он только
        # пересказывается — в карту на диске и в лог. Снимаем имя здесь, один
        # раз для всех потребителей. Хвост пути остаётся: по нему приложение
        # и опознаётся дальше (`_app_family_from_app_id` ищет в нём подстроки
        # вроде `telegram desktop`).
        path = redact_user_path(path)
        if app not in {"Discord", "Telegram", "WhatsApp", "Games", "GamesDirect", "OBS", "Spotify", "AI Apps", "DNS-AI"}:
            app = None
        with self._lock:
            self._cache[pid] = {"ts": now, "path": path, "app": app}
        return path, app

    def _query_image_path(self, pid):
        handle = self._kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return ""
        try:
            size = wintypes.DWORD(MAX_PATH)
            buffer = ctypes.create_unicode_buffer(MAX_PATH)
            ok = self._kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size))
            if ok:
                return buffer.value[: size.value]
            return ""
        finally:
            self._kernel32.CloseHandle(handle)


class RedirectState:
    def __init__(self):
        self._lock = threading.Lock()
        self.ready = False
        self.handles = {"network": "starting", "flow": "starting", "socket": "starting"}
        self.meta = {"elevated": False, "requires_admin": False, "last_error": ""}
        self.stats = {"redirected_tcp": 0, "restored_tcp": 0, "bypassed_tcp": 0}
        self.recent = collections.deque(maxlen=120)

    def set_handle(self, name, status):
        with self._lock:
            self.handles[str(name)] = str(status)
            self.ready = self.handles.get("network") == "open" and (
                self.handles.get("flow") == "open" or self.handles.get("socket") == "open"
            )

    def set_meta(self, key, value):
        with self._lock:
            self.meta[str(key)] = value

    def count(self, key, event=None):
        with self._lock:
            self.stats[str(key)] = int(self.stats.get(str(key), 0)) + 1
            if event:
                self.recent.appendleft(dict(event))

    def snapshot(self):
        with self._lock:
            return {
                "ts": time.time(),
                "ready": bool(self.ready),
                "handles": dict(self.handles),
                "meta": dict(self.meta),
                "stats": dict(self.stats),
                "recent_events": list(self.recent),
            }


class RedirectMap:
    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._entries = {"tcp": {}, "udp": {}}
        self._last_write = 0.0

    def _cleanup_locked(self):
        now = time.time()
        for bucket in list(self._entries.keys()):
            entries = self._entries.get(bucket) or {}
            expired = [key for key, value in entries.items() if float(value.get("expires", 0.0)) < now]
            for key in expired:
                entries.pop(key, None)

    def put(self, local_ip, local_port, payload, protocol="tcp"):
        proto = str(protocol or "tcp").strip().lower()
        if proto not in {"tcp", "udp"}:
            proto = "tcp"
        key = f"{local_ip}:{int(local_port)}"
        with self._lock:
            item = dict(payload or {})
            item["local_host"] = str(local_ip)
            item["local_port"] = int(local_port)
            item["protocol"] = proto
            item["updated"] = time.time()
            item["expires"] = time.time() + MAP_TTL_SECONDS
            self._entries.setdefault(proto, {})[key] = item
            self._cleanup_locked()
            # TCP bootstrap is latency-sensitive: if the redirected socket
            # reaches TgRelay/proxy before the map hits disk, Telegram stalls
            # waiting for context. Force immediate writes for TCP; keep UDP
            # coalescing to avoid unnecessary churn during media/call bursts.
            self._write_locked(force=(proto == "tcp"))

    def remove(self, local_ip, local_port, protocol="tcp"):
        proto = str(protocol or "tcp").strip().lower()
        if proto not in {"tcp", "udp"}:
            proto = "tcp"
        key = f"{local_ip}:{int(local_port)}"
        with self._lock:
            entries = self._entries.setdefault(proto, {})
            existing = entries.get(key)
            if isinstance(existing, dict):
                item = dict(existing)
                now = time.time()
                item["updated"] = now
                item["expires"] = now + MAP_REMOVE_GRACE_SECONDS
                item["closing"] = True
                entries[key] = item
            else:
                entries.pop(key, None)
            self._write_locked(force=(proto == "tcp"))

    def _write_locked(self, force=False):
        now = time.time()
        if not force and (now - self._last_write < 0.04):
            return
        self._last_write = now
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        payload = {
            "version": 2,
            "updated": now,
            "tcp": dict(self._entries.get("tcp") or {}),
            "udp": dict(self._entries.get("udp") or {}),
        }
        temp_path = f"{self.path}.tmp"
        try:
            with open(temp_path, "w", encoding="utf-8", newline="") as f:
                json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))
            for _ in range(5):
                try:
                    os.replace(temp_path, self.path)
                    return
                except PermissionError:
                    time.sleep(0.03)
                except OSError as exc:
                    if getattr(exc, "winerror", None) == ERROR_ACCESS_DENIED:
                        time.sleep(0.03)
                        continue
                    raise
            # Some Windows readers keep the destination open without delete-share.
            # Do a best-effort in-place rewrite instead of killing the redirect worker.
            with open(self.path, "w", encoding="utf-8", newline="") as f:
                json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))
        finally:
            with contextlib.suppress(Exception):
                if os.path.exists(temp_path):
                    os.remove(temp_path)


def _tuple_key(proto, src_ip, src_port, dst_ip, dst_port):
    return (
        str(proto or "").lower(),
        str(src_ip or "").lower(),
        int(src_port or 0),
        str(dst_ip or "").lower(),
        int(dst_port or 0),
    )


# RFC 6598 shared space: `is_private` is False for it, but it is never an internet host. Tailscale
# hands out 100.64.0.0/10 (peers, MagicDNS at 100.100.100.100), so those flows stay untouched.
_SHARED_ADDRESS_SPACE = ipaddress.ip_network("100.64.0.0/10")


def _is_global_target(host):
    try:
        addr = ipaddress.ip_address(str(host or ""))
        if addr.version == 4 and addr in _SHARED_ADDRESS_SPACE:
            return False
        return not (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_private)
    except ValueError:
        return False


def _parse_ipv4_tcp(packet):
    data = bytes(packet or b"")
    if len(data) < 40:
        return None
    if data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl + 20:
        return None
    if int(data[9]) != IPPROTO_TCP:
        return None
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])
    src_port = int.from_bytes(data[ihl:ihl + 2], "big")
    dst_port = int.from_bytes(data[ihl + 2:ihl + 4], "big")
    flags = int(data[ihl + 13])
    return {
        "ihl": ihl,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "flags": flags,
    }


def _parse_ipv4_udp(packet):
    data = bytes(packet or b"")
    if len(data) < 28:
        return None
    if data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl + 8:
        return None
    if int(data[9]) != IPPROTO_UDP:
        return None
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])
    src_port = int.from_bytes(data[ihl:ihl + 2], "big")
    dst_port = int.from_bytes(data[ihl + 2:ihl + 4], "big")
    return {
        "protocol": "udp",
        "ihl": ihl,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
    }


def _parse_tcp_packet(packet):
    if packet and packet[0] >> 4 == 6:
        # DNS-AI native DoH can choose either family. Fragmented/extended IPv6 is left intact.
        if len(packet) < 60 or packet[6] != IPPROTO_TCP:
            return None
        return {"ihl": 40, "src_ip": socket.inet_ntop(socket.AF_INET6, packet[8:24]),
                "dst_ip": socket.inet_ntop(socket.AF_INET6, packet[24:40]),
                "src_port": int.from_bytes(packet[40:42], "big"),
                "dst_port": int.from_bytes(packet[42:44], "big"), "flags": packet[53]}
    return _parse_ipv4_tcp(packet)


def _rewrite_tcp_packet(packet, **changes):
    if packet[0] >> 4 != 6:
        return _rewrite_ipv4_tcp(packet, **changes)
    data = bytearray(packet)
    for key, start in (("src_ip", 8), ("dst_ip", 24)):
        if changes.get(key) is not None:
            data[start:start + 16] = socket.inet_pton(socket.AF_INET6, changes[key])
    for key, start in (("src_port", 40), ("dst_port", 42)):
        if changes.get(key) is not None:
            data[start:start + 2] = int(changes[key]).to_bytes(2, "big")
    data[56:58] = b"\x00\x00"
    return bytes(data)


def _tcp_owner_pid(parsed):
    """Resolve SYN ownership before static capture; never recapture our proxy's direct fallback."""
    v6 = ":" in parsed["src_ip"]
    family, row_size = (socket.AF_INET6, 56) if v6 else (socket.AF_INET, 24)
    size = wintypes.ULONG(0)
    api = ctypes.WinDLL("iphlpapi", use_last_error=True).GetExtendedTcpTable
    api.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL,
                    wintypes.ULONG, wintypes.ULONG, wintypes.ULONG]
    api(None, ctypes.byref(size), False, family, 5, 0)
    for _ in range(3):
        table = ctypes.create_string_buffer(size.value)
        rc = api(table, ctypes.byref(size), False, family, 5, 0)
        if rc == 122:
            continue
        if rc:
            raise OSError(rc, "GetExtendedTcpTable")
        raw = table.raw
        for index in range(int.from_bytes(raw[:4], "little")):
            row = raw[4 + index * row_size:4 + (index + 1) * row_size]
            address = socket.inet_ntop(family, row[:16] if v6 else row[4:8])
            offset = 20 if v6 else 8
            remote_offset, remote_port_offset = (24, 44) if v6 else (12, 16)
            remote = socket.inet_ntop(family, row[remote_offset:remote_offset + (16 if v6 else 4)])
            if (address == parsed["src_ip"] and int.from_bytes(row[offset:offset + 2], "big") == parsed["src_port"]
                    and remote == parsed["dst_ip"]
                    and int.from_bytes(row[remote_port_offset:remote_port_offset + 2], "big") == parsed["dst_port"]):
                return int.from_bytes(row[-4:], "little")
        return None
    raise OSError("TCP owner table kept changing")


def _rewrite_ipv4_tcp(packet, *, src_ip=None, src_port=None, dst_ip=None, dst_port=None):
    data = bytearray(packet)
    ihl = (data[0] & 0x0F) * 4
    if src_ip is not None:
        data[12:16] = socket.inet_aton(str(src_ip))
    if dst_ip is not None:
        data[16:20] = socket.inet_aton(str(dst_ip))
    if src_port is not None:
        data[ihl:ihl + 2] = int(src_port).to_bytes(2, "big")
    if dst_port is not None:
        data[ihl + 2:ihl + 4] = int(dst_port).to_bytes(2, "big")
    # Let WinDivert recalculate IP/TCP checksums.
    data[10:12] = b"\x00\x00"
    tcp_header_len = ((data[ihl + 12] >> 4) & 0x0F) * 4
    if len(data) >= ihl + max(20, tcp_header_len):
        data[ihl + 16:ihl + 18] = b"\x00\x00"
    return bytes(data)


def _rewrite_ipv4_udp(packet, *, src_ip=None, src_port=None, dst_ip=None, dst_port=None):
    data = bytearray(packet)
    ihl = (data[0] & 0x0F) * 4
    if src_ip is not None:
        data[12:16] = socket.inet_aton(str(src_ip))
    if dst_ip is not None:
        data[16:20] = socket.inet_aton(str(dst_ip))
    if src_port is not None:
        data[ihl:ihl + 2] = int(src_port).to_bytes(2, "big")
    if dst_port is not None:
        data[ihl + 2:ihl + 4] = int(dst_port).to_bytes(2, "big")
    data[10:12] = b"\x00\x00"
    if len(data) >= ihl + 8:
        data[ihl + 6:ihl + 8] = b"\x00\x00"
    return bytes(data)


class RedirectService:
    def __init__(self, log_path, state_path, map_path, tcp_proxy_port=17870, udp_proxy_port=17871, telegram_relay_port=1372, filter_text=NETWORK_FILTER):
        self.base_dir = BASE_DIR
        self.bin_dir = os.path.join(self.base_dir, "bin")
        self.log_path = log_path
        self._log_sink = None
        self.state_path = state_path
        self.map = RedirectMap(map_path)
        self.tcp_proxy_port = int(tcp_proxy_port)
        self.udp_proxy_port = int(udp_proxy_port)
        self.telegram_relay_port = int(telegram_relay_port)
        self.filter_text = str(filter_text or NETWORK_FILTER)
        self.api = WinDivertApi(self.bin_dir)
        self.resolver = ProcessResolver()
        self.state = RedirectState()
        self._stop_event = threading.Event()
        self._threads = []
        self._handles = []
        self._write_lock = threading.Lock()
        self._flow_lock = threading.Lock()
        self._tuple_to_flow = {}
        self._flow_to_tuples = {}
        self._sessions = {}
        self._redirected_tcp = {}
        self._redirect_sweep_ts = 0.0
        self._log_limiter = {}
        self._telegram_networks = _load_ip_networks(_data_file("ip", "telegram.txt"))
        self._games_networks = _load_ip_networks(_data_file("ip", "games.txt"))

    def _is_games_target(self, host):
        try:
            addr = ipaddress.ip_address(str(host or "").strip())
        except Exception:
            return False
        for net in self._games_networks:
            try:
                if addr in net:
                    return True
            except Exception:
                continue
        return False

    def _open_with_fallbacks(self, source, filter_candidates, layer, priority, flags):
        candidates = []
        seen = set()
        for raw in filter_candidates:
            text = str(raw or "").strip()
            if not text or text in seen:
                continue
            seen.add(text)
            candidates.append(text)
        last_exc = None
        for idx, candidate in enumerate(candidates):
            try:
                if idx > 0:
                    self.log(f"[NovaDivert][Redirect] {source} filter fallback -> \"{candidate}\".")
                return self.api.open(candidate, layer, priority, flags), candidate
            except OSError as exc:
                last_exc = exc
                if getattr(exc, "winerror", None) != ERROR_INVALID_NAME or idx >= len(candidates) - 1:
                    raise
                self.log(
                    f"[NovaDivert][Redirect] {source} filter rejected (WinError 123): \"{candidate}\". "
                    "Пробуем совместимый вариант."
                )
        if last_exc:
            raise last_exc
        raise RuntimeError(f"{source} filter candidates are empty")

    def _is_telegram_target(self, host):
        try:
            addr = ipaddress.ip_address(str(host or "").strip())
        except Exception:
            return False
        for net in self._telegram_networks:
            try:
                if addr in net:
                    return True
            except Exception:
                continue
        return False

    def _service_port_for_app_family(self, app_family, target_host=None):
        family = str(app_family or "").strip().lower()
        if family == "telegram":
            if self._is_telegram_target(target_host):
                return int(self.telegram_relay_port)
            return int(self.tcp_proxy_port)
        return int(self.tcp_proxy_port)

    def _service_port_for_meta(self, meta):
        if str((meta or {}).get("protocol") or "").strip().lower() == "udp":
            return int(self.udp_proxy_port)
        return self._service_port_for_app_family(
            (meta or {}).get("app_family"),
            (meta or {}).get("remote_ip"),
        )

    def log(self, message):
        line = f"{time.strftime('%H:%M:%S')} {message}"
        sink = self._log_sink
        if sink is not None:
            sink.write(line)
            return
        # Запасной путь: без модуля — как раньше, дорого, но работает.
        with self._write_lock:
            os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8", newline="") as f:
                f.write(line + "\n")

    def write_state(self):
        payload = self.state.snapshot()
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        temp_path = f"{self.state_path}.tmp"
        with open(temp_path, "w", encoding="utf-8", newline="") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        os.replace(temp_path, self.state_path)

    def _format_addr(self, words):
        return self.api.format_ipv6(words)

    def _event_payload(self, source, addr):
        data = addr.Flow if source == "flow" else addr.Socket
        proto_num = int(data.Protocol)
        if proto_num not in {IPPROTO_TCP, IPPROTO_UDP}:
            return None
        # A WebRTC/ICE UDP socket binds a local port and sendto()s several
        # candidates without ever connect()-ing, so SOCKET_CONNECT/FLOW_ESTABLISHED
        # never fire for it and it was invisible to the redirect map entirely
        # (map stayed "udp":{} while bypassed_udp climbed). BIND is the only
        # event such a socket produces; it has no remote address, so it can only
        # feed a local-port-keyed session (_index_bind_payload), not a full flow.
        is_bind = int(addr.event) == WINDIVERT_EVENT_SOCKET_BIND
        if is_bind and (source != "socket" or proto_num != IPPROTO_UDP):
            return None
        pid = int(data.ProcessId)
        process_path, app = self.resolver.resolve(pid)
        # Проверяем есть ли папка в списке исключений, чтобы игнорировать процессы из неё
        if process_path:
            normalized_path = process_path.lower()
            if any(folder in normalized_path for folder in BYPASS_DIRECT_FOLDERS):
                return None
        if app == "DNS-AI" and not dns_ai_route_state():
            return None
        if app not in APP_FAMILY:
            return None
        direct_bypass = app == "GamesDirect"
        if not direct_bypass and not _app_redirect_enabled(app):
            return None
        if proto_num == IPPROTO_UDP and (direct_bypass or not _app_udp_redirect_enabled(app)):
            return None
        local_ip = self._format_addr(data.LocalAddr)
        if ":" in local_ip:
            return None
        local_port = int(data.LocalPort)
        protocol = "udp" if proto_num == IPPROTO_UDP else "tcp"
        if is_bind:
            return {
                "protocol": protocol,
                "source": source,
                "event": "socket-bind",
                "app": app,
                "app_family": APP_FAMILY.get(app, ""),
                "pid": pid,
                "exe": process_path,
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": "",
                "remote_port": 0,
                "flow_key": "",
                "timestamp": time.time(),
            }
        remote_ip = self._format_addr(data.RemoteAddr)
        if ":" in remote_ip and app != "DNS-AI":
            return None
        remote_port = int(data.RemotePort)
        if not _is_global_target(remote_ip):
            return None
        flow_key = f"{protocol}|{local_ip}|{local_port}|{remote_ip}|{remote_port}|{pid}"
        return {
            "protocol": protocol,
            "source": source,
            "event": EVENT_LABELS.get(addr.event, f"event-{addr.event}"),
            "app": app,
            "app_family": APP_FAMILY.get(app, ""),
            "pid": pid,
            "exe": process_path,
            "local_ip": local_ip,
            "local_port": local_port,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "flow_key": flow_key,
            "timestamp": time.time(),
        }

    def _index_flow_payload(self, payload):
        flow_key = str(payload.get("flow_key") or "")
        if not flow_key:
            return
        protocol = str(payload.get("protocol") or "tcp").strip().lower()
        local_ip = payload["local_ip"]
        remote_ip = payload["remote_ip"]
        local_port = int(payload["local_port"])
        remote_port = int(payload["remote_port"])
        tuples = [
            _tuple_key(protocol, local_ip, local_port, remote_ip, remote_port),
            _tuple_key(protocol, remote_ip, remote_port, local_ip, local_port),
        ]
        meta = {
            "protocol": protocol,
            "app": payload.get("app"),
            "app_family": payload.get("app_family"),
            "pid": int(payload.get("pid") or 0),
            "exe": payload.get("exe") or "",
            "local_ip": local_ip,
            "local_port": local_port,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "preferred_egress": PREFERRED_EGRESS.get(str(payload.get("app_family") or ""), 1),
            "service_port": self._service_port_for_app_family(payload.get("app_family"), remote_ip),
        }
        with self._flow_lock:
            old = self._flow_to_tuples.pop(flow_key, set())
            for item in old:
                self._tuple_to_flow.pop(item, None)
            self._flow_to_tuples[flow_key] = set(tuples)
            for item in tuples:
                self._tuple_to_flow[item] = dict(meta)
            if meta["app_family"] != "games-steam-direct":
                self._sessions[(protocol, local_ip.lower(), local_port)] = dict(meta)
        if meta["app_family"] == "games-steam-direct":
            return
        self.map.put(local_ip, local_port, {
            "target_host": remote_ip,
            "target_port": remote_port,
            "app_id": meta["exe"],
            "app_family": meta["app_family"],
            "process_id": meta["pid"],
            "preferred_egress": meta["preferred_egress"],
            "source": "windivert",
        }, protocol=protocol)

    def _index_bind_payload(self, payload):
        """SOCKET_BIND has no remote address, so it can only seed a session
        keyed by local port — enough for the network worker to attribute an
        outbound datagram to an app before any remote is known (see the
        _lookup_session fallback in _network_worker's UDP branch)."""
        protocol = str(payload.get("protocol") or "udp").strip().lower()
        local_ip = payload["local_ip"]
        local_port = int(payload["local_port"])
        meta = {
            "protocol": protocol,
            "app": payload.get("app"),
            "app_family": payload.get("app_family"),
            "pid": int(payload.get("pid") or 0),
            "exe": payload.get("exe") or "",
            "local_ip": local_ip,
            "local_port": local_port,
            "remote_ip": "",
            "remote_port": 0,
            "preferred_egress": PREFERRED_EGRESS.get(str(payload.get("app_family") or ""), 1),
            "service_port": self._service_port_for_app_family(payload.get("app_family"), None),
        }
        with self._flow_lock:
            key = (protocol, local_ip.lower(), local_port)
            existing = self._sessions.get(key)
            if existing and existing.get("remote_ip"):
                # A real flow/connect event for this port already knows the
                # remote; do not clobber it with a remote-less bind entry.
                return
            self._sessions[key] = meta

    def _remove_flow_payload(self, payload):
        flow_key = str(payload.get("flow_key") or "")
        protocol = str(payload.get("protocol") or "tcp").strip().lower()
        local_ip = str(payload.get("local_ip") or "")
        local_port = int(payload.get("local_port") or 0)
        with self._flow_lock:
            tuples = self._flow_to_tuples.pop(flow_key, set())
            for item in tuples:
                self._tuple_to_flow.pop(item, None)
                self._redirected_tcp.pop(item, None)
            self._sessions.pop((protocol, local_ip.lower(), local_port), None)
        if local_ip and local_port:
            self.map.remove(local_ip, local_port, protocol=protocol)

    def _flow_worker(self, source, layer, priority):
        handle = None
        try:
            handle, filter_used = self._open_with_fallbacks(
                source,
                ("tcp or udp", "true"),
                layer,
                priority,
                WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
            )
            self._handles.append(handle)
            self.state.set_handle(source, "open")
            self.log(f"[NovaDivert][Redirect] {source} handle open filter=\"{filter_used}\".")
            while not self._stop_event.is_set():
                try:
                    addr, _packet = self.api.recv(handle, packet_size=0)
                except OSError as exc:
                    if exc.winerror in {ERROR_OPERATION_ABORTED, ERROR_INVALID_HANDLE, ERROR_NO_DATA}:
                        break
                    self.log(f"[NovaDivert][Redirect] {source} recv-error {exc}.")
                    time.sleep(0.15)
                    continue
                payload = self._event_payload(source, addr)
                if not payload:
                    continue
                if payload["event"] in {"flow-established", "socket-connect"}:
                    self._index_flow_payload(payload)
                elif payload["event"] == "socket-bind":
                    self._index_bind_payload(payload)
                elif payload["event"] == "flow-deleted":
                    self._remove_flow_payload(payload)
        except Exception as exc:
            if isinstance(exc, OSError) and getattr(exc, "winerror", None) == ERROR_ACCESS_DENIED:
                self.state.set_handle(source, f"access-denied: {exc}")
                self.state.set_meta("requires_admin", True)
                self.state.set_meta("last_error", "access denied")
            else:
                self.state.set_handle(source, f"error: {exc}")
                self.state.set_meta("last_error", str(exc))
            self.log(f"[NovaDivert][Redirect] {source} worker-error: {exc}")
        finally:
            if handle:
                self.api.shutdown(handle)
                self.api.close(handle)
                with contextlib.suppress(ValueError):
                    self._handles.remove(handle)
            status = str(self.state.snapshot().get("handles", {}).get(source, ""))
            if not (status.startswith("error:") or status.startswith("access-denied:")):
                self.state.set_handle(source, "closed")

    def _lookup_flow(self, parsed):
        key = _tuple_key(parsed.get("protocol") or "tcp", parsed["src_ip"], parsed["src_port"], parsed["dst_ip"], parsed["dst_port"])
        with self._flow_lock:
            return dict(self._tuple_to_flow.get(key) or {})

    def _dns_ai_meta(self, parsed):
        if not is_dns_ai_endpoint(parsed["dst_ip"], parsed["dst_port"]):
            return None
        session = self._lookup_session("tcp", parsed["src_ip"], parsed["src_port"])
        if (session.get("app_family") == "dns_ai" and session.get("remote_ip") == parsed["dst_ip"]
                and session.get("remote_port") == parsed["dst_port"]):
            return session
        try:
            pid = _tcp_owner_pid(parsed)
        except OSError as error:
            if self._should_log("dns_ai_owner_error"):
                self.log(f"[DNS-AI] Не удалось определить владельца DNS-соединения: {error}")
            return {"app_family": "dns-ai-direct"}
        # An unattributed SYN is left alone rather than risk a proxy -> proxy loop.
        if pid is None:
            return {"app_family": "dns-ai-direct"}
        # Nova's own direct DoH probe must stay direct, or it would measure the proxy's fallback.
        if pid == dns_ai_route_state().get("owner_pid"):
            return {"app_family": "dns-ai-direct"}
        root = os.path.dirname(os.path.dirname(self.map.path))
        for filename in ("NovaDivertTcpProxy.pid", "NovaWfpTcpProxy.pid"):
            try:
                with open(os.path.join(root, "temp", filename), encoding="utf-8") as stream:
                    payload = json.load(stream)
                    if not isinstance(payload, dict):
                        raise ValueError("Proxy PID record must be an object")
                    if int(payload.get("pid") or 0) == pid:
                        return {"app_family": "dns-ai-direct"}
            except FileNotFoundError:
                continue
            except (OSError, ValueError) as error:
                if self._should_log("dns_ai_pid_error"):
                    self.log(f"[DNS-AI] Не удалось прочитать PID прокси: {error}")
                return {"app_family": "dns-ai-direct"}
        return {"app": "DNS-AI", "app_family": "dns_ai", "pid": pid,
                "exe": "", "preferred_egress": 1}

    def _lookup_session(self, protocol, local_ip, local_port):
        local_port = int(local_port)
        local_ip_key = str(local_ip).lower()
        protocol = str(protocol or "tcp").strip().lower()
        with self._flow_lock:
            exact = self._sessions.get((protocol, local_ip_key, local_port))
            if exact:
                return dict(exact)
            for (session_proto, _session_ip, session_port), meta in self._sessions.items():
                try:
                    if str(session_proto or "").strip().lower() != protocol:
                        continue
                    if (":" in str(_session_ip)) != (":" in local_ip_key):
                        continue
                    if int(session_port) == local_port:
                        return dict(meta)
                except Exception:
                    continue
        return {}

    def _is_redirected_flow(self, flow_key):
        with self._flow_lock:
            return flow_key in self._redirected_tcp

    def _guard_late_attribution(self, flow_key, meta, opens_flow):
        """Не уводить в прокси поток, чей SYN мы уже пропустили наружу.

        Метаданные процесса могут опоздать: событие сокета и сам пакет читают
        два разных потока, и на ПЕРВОМ соединении процесса пакет обгоняет
        событие. Измерено вживую: у отдельных запусков curl мимо прошло 6 из 9,
        а внутри одного процесса подряд — первое соединение мимо, все
        последующие пойманы.

        К моменту, когда meta появляется, соединение уже установлено напрямую с
        настоящим сервером. Увести его середину в прокси нельзя: у прокси нет
        состояния для потока, чьё рукопожатие он не принимал, и соединение
        умирает молча — клиент шлёт, ответа нет никогда, в логе прокси пусто.
        Так пропадал вход Path of Exile: 172.65.204.172:12995 напрямую
        доступен, коннект проходил, а первый же байт исчезал. Пусть такой поток
        идёт напрямую — так он хотя бы работает.
        """
        if not meta or opens_flow or self._is_redirected_flow(flow_key):
            return meta
        self.state.count("late_attribution_tcp")
        return {}

    def _remember_redirect_flow(self, flow_key, parsed, meta, service_port):
        """Записать поток, чей SYN мы увели в прокси, и обратный путь для него.

        Две вещи, без которых перенаправление TCP не работает вовсе.

        Первая — сессия. Обратный пакет от прокси восстанавливается в
        `_lookup_session` по локальному адресу клиента, а заполняло эту таблицу
        только событие потока (`_index_flow_payload`). У запасного пути по
        `ip/games.txt` события потока нет по определению: он срабатывает именно
        тогда, когда метаданных процесса ещё нет. SYN уходил в прокси, прокси
        отвечал SYN-ACK со своего адреса, клиент такого отправителя не ждал — и
        соединение навсегда оставалось в SYN-SENT. В логе прокси при этом не
        было ни строчки: `_handle_client` вызывается только после рукопожатия.
        Проверено вживую: connect на 172.65.204.172:443 — редирект в логе есть,
        accepted у прокси нет, клиент отваливается по таймауту.

        Вторая — отметка самого потока. По ней `_network_worker` отличает
        соединение, которое мы вели с самого SYN, от чужого, уже установленного
        напрямую.
        """
        now = time.time()
        session = {
            "protocol": "tcp",
            "app": meta.get("app"),
            "app_family": meta.get("app_family") or "",
            "pid": int(meta.get("pid") or 0),
            "exe": meta.get("exe") or "",
            "local_ip": parsed["src_ip"],
            "local_port": int(parsed["src_port"]),
            "remote_ip": parsed["dst_ip"],
            "remote_port": int(parsed["dst_port"]),
            "preferred_egress": int(meta.get("preferred_egress") or 1),
            "service_port": int(service_port),
            "synthetic": True,
            "ts": now,
        }
        session_key = ("tcp", str(parsed["src_ip"]).lower(), int(parsed["src_port"]))
        with self._flow_lock:
            self._redirected_tcp[flow_key] = now
            existing = self._sessions.get(session_key)
            if not existing or not existing.get("remote_ip"):
                self._sessions[session_key] = session
            if now - float(self._redirect_sweep_ts or 0.0) >= REDIRECT_SWEEP_INTERVAL_SECONDS:
                self._redirect_sweep_ts = now
                for stale in [
                    key for key, ts in self._redirected_tcp.items()
                    if now - float(ts or 0.0) > REDIRECTED_FLOW_TTL_SECONDS
                ]:
                    self._redirected_tcp.pop(stale, None)
                # Синтетические сессии не удаляет никто: события flow-deleted
                # для потока без метаданных процесса не приходит.
                for stale in [
                    key for key, value in self._sessions.items()
                    if value.get("synthetic")
                    and now - float(value.get("ts") or 0.0) > REDIRECTED_FLOW_TTL_SECONDS
                ]:
                    self._sessions.pop(stale, None)

    def _should_log(self, key):
        now = time.time()
        last = float(self._log_limiter.get(key) or 0.0)
        if now - last < 5.0:
            return False
        self._log_limiter[key] = now
        return True

    def _network_worker(self):
        handle = None
        try:
            handle, filter_used = self._open_with_fallbacks(
                "network",
                (
                    self.filter_text,
                    "outbound and (tcp or udp)",
                    "outbound",
                ),
                WINDIVERT_LAYER_NETWORK,
                WINDIVERT_REDIRECT_NETWORK_PRIORITY,
                0,
            )
            self._handles.append(handle)
            self.state.set_handle("network", "open")
            self.log(
                f"[NovaDivert][Redirect] network handle open filter=\"{filter_used}\" "
                f"tcp_proxy_port={self.tcp_proxy_port} udp_proxy_port={self.udp_proxy_port} telegram_port={self.telegram_relay_port}."
            )
            while not self._stop_event.is_set():
                try:
                    addr, packet = self.api.recv(handle, packet_size=NETWORK_CAPTURE_SIZE)
                except OSError as exc:
                    if exc.winerror in {ERROR_OPERATION_ABORTED, ERROR_INVALID_HANDLE, ERROR_NO_DATA}:
                        break
                    self.log(f"[NovaDivert][Redirect] network recv-error {exc}.")
                    time.sleep(0.15)
                    continue
                if len(packet) >= 40 and (packet[0] >> 4) == 6:
                    try:
                        dst_ip = ipaddress.ip_address(packet[24:40])
                        if any(dst_ip in net for net in _DROPPED_IPV6_NETWORKS):
                            # Drop Telegram/Discord-voice IPv6 packets to force fast fallback to IPv4
                            log_key = f"drop_ipv6|{dst_ip}"
                            if self._should_log(log_key):
                                service = "Discord" if any(dst_ip in net for net in _DISCORD_IPV6_NETWORKS) else "Telegram"
                                self.log(f"[NovaDivert][Redirect] Dropped {service} IPv6 packet to {dst_ip} to force fast IPv4 fallback.")
                            continue
                    except Exception:
                        pass
                modified = packet
                recalc = False
                send_addr = addr
                parsed = _parse_tcp_packet(packet)
                if parsed:
                    parsed["protocol"] = "tcp"
                    # Proxy -> app: restore original source so the client sees the real remote endpoint.
                    if int(parsed["src_port"]) in {self.tcp_proxy_port, self.telegram_relay_port}:
                        meta = self._lookup_session("tcp", parsed["dst_ip"], parsed["dst_port"])
                        if meta:
                            modified = _rewrite_tcp_packet(
                                packet,
                                src_ip=meta["remote_ip"],
                                src_port=meta["remote_port"],
                                dst_ip=meta["local_ip"],
                                dst_port=meta["local_port"],
                            )
                            recalc = True
                            send_addr = _as_inbound_for_remote(addr, meta["remote_ip"])
                            self.state.count("restored_tcp", {
                                "event": "restore",
                                "app": meta.get("app"),
                                "target": f"{meta['remote_ip']}:{meta['remote_port']}",
                            })

                    # App -> remote: redirect to the local transparent TCP proxy.
                    elif int(parsed["dst_port"]) not in {self.tcp_proxy_port, self.telegram_relay_port} and _is_global_target(parsed["dst_ip"]):
                        flow_key = _tuple_key(
                            "tcp",
                            parsed["src_ip"],
                            parsed["src_port"],
                            parsed["dst_ip"],
                            parsed["dst_port"],
                        )
                        tcp_flags = int(parsed.get("flags") or 0)
                        opens_flow = bool(tcp_flags & TCP_FLAG_SYN) and not (tcp_flags & TCP_FLAG_ACK)
                        meta = self._lookup_flow(parsed)
                        dns_ai_meta = self._dns_ai_meta(parsed)
                        if dns_ai_meta is not None:
                            meta = dns_ai_meta
                        elif meta.get("app_family") == "dns_ai" and not dns_ai_route_state():
                            meta = {}
                        direct_app_flow = bool(
                            meta and meta.get("app_family") in {"games-steam-direct", "dns-ai-direct"}
                        )
                        if (
                            meta
                            and meta.get("app_family") == "telegram"
                            and _is_novagram_exe(meta.get("exe"))
                            and not self._is_telegram_target(parsed["dst_ip"])
                        ):
                            # NovaGram's own infrastructure: the WSS relay on Cloudflare worker zones, its DoH
                            # (1.1.1.1), the nova-app.eu hosts. With the Telegram row on «Авто» these were
                            # redirected as a Telegram process and the proxy took `direct` away from them, so
                            # the relay timed out and NovaGram lost its connection (G146). Telegram's own
                            # addresses (MTProto) stay on the Telegram policy.
                            direct_app_flow = True
                            self.state.count("novagram_offlist_tcp_direct")
                        if direct_app_flow:
                            meta = {}
                        if (
                            not meta
                            and not direct_app_flow
                            and _current_route_mode_for_app("Games") != "direct"
                            and int(parsed["dst_port"]) in GAMES_STATIC_FALLBACK_PORTS
                            and self._is_games_target(parsed["dst_ip"])
                        ):
                            # Observer may have missed the socket-connect event for the PoE
                            # patch/update server (it opens very early / from the launcher stub).
                            # Fall back to the static Games IP list so the patch connection is
                            # always intercepted and routed via WARP by the TCP proxy. Other
                            # game TCP ports use the normal process-aware Games flow metadata.
                            meta = {
                                "app": "Games",
                                "app_family": "games",
                                "exe": "",
                                "pid": 0,
                                "preferred_egress": 1,
                            }
                        meta = self._guard_late_attribution(flow_key, meta, opens_flow)
                        if meta:
                            if meta.get("app_family") == "telegram" and not self._is_telegram_target(parsed["dst_ip"]):
                                # Телеграм-процесс, но адрес не телеграмовский:
                                # обновления, DNS, хосты мини-приложений. Здесь
                                # стоял `continue`, который перепрыгивал через
                                # единственный api.send в конце цикла — то есть
                                # пакет не уходил НИКУДА, при счётчике с именем
                                # bypassed, читающемся ровно наоборот.
                                # Просто пропустить его тоже нельзя: meta для
                                # такого потока существует только когда режим
                                # Telegram не «direct», и тогда прямой выход —
                                # это настоящий IP наружу. Правильный адресат
                                # уже назван самим модулем: для нелистового
                                # адреса _service_port_for_meta возвращает общий
                                # tcp_proxy_port, а прокси умеет app_family
                                # telegram с нетелеграмовским адресом
                                # (NovaWFP/proxy/tcp_proxy.py, ветка
                                # is_telegram_app). Отдельный счётчик — потому
                                # что bypassed_tcp растёт ещё и от потоков без
                                # meta и одним числом их было не разделить.
                                self.state.count("telegram_offlist_tcp")
                            service_port = self._service_port_for_meta(meta)
                            # Redirect to the packet's local interface where
                            # the transparent proxy listens on 0.0.0.0.
                            # WinDivert loopback injection to 127.0.0.1 is
                            # unreliable on some Windows stacks and leaves
                            # clients stuck in SYN-SENT.
                            proxy_host = str(parsed.get("src_ip") or "").strip() or "127.0.0.1"
                            modified = _rewrite_tcp_packet(
                                packet,
                                dst_ip=proxy_host,
                                dst_port=service_port,
                            )
                            recalc = True
                            send_addr = _as_local_proxy_inbound(addr)
                            self._remember_redirect_flow(flow_key, parsed, meta, service_port)
                            self.state.count("redirected_tcp", {
                                "event": "redirect",
                                "app": meta.get("app"),
                                "target": f"{parsed['dst_ip']}:{parsed['dst_port']}",
                            })
                            self.map.put(parsed["src_ip"], parsed["src_port"], {
                                "target_host": parsed["dst_ip"],
                                "target_port": parsed["dst_port"],
                                "app_id": meta.get("exe") or "",
                                "app_family": meta.get("app_family") or "",
                                "process_id": int(meta.get("pid") or 0),
                                "preferred_egress": int(meta.get("preferred_egress") or 1),
                                "service_port": int(service_port),
                                "source": "windivert",
                            }, protocol="tcp")
                            log_key = f"{meta.get('app')}|{parsed['dst_ip']}:{parsed['dst_port']}"
                            if self._should_log(log_key):
                                self.log(
                                    f"[NovaDivert][Redirect] tcp app={meta.get('app')} "
                                    f"{parsed['src_ip']}:{parsed['src_port']} -> {parsed['dst_ip']}:{parsed['dst_port']} "
                                    f"via {proxy_host}:{service_port}"
                                )
                        else:
                            self.state.count("bypassed_tcp")
                else:
                    parsed = _parse_ipv4_udp(packet)
                    if parsed:
                        if self.udp_proxy_port > 0 and int(parsed["src_port"]) == self.udp_proxy_port:
                            meta = self._lookup_session("udp", parsed["dst_ip"], parsed["dst_port"])
                            if meta:
                                modified = _rewrite_ipv4_udp(
                                    packet,
                                    src_ip=meta["remote_ip"],
                                    src_port=meta["remote_port"],
                                    dst_ip=meta["local_ip"],
                                    dst_port=meta["local_port"],
                                )
                                recalc = True
                                send_addr = _as_inbound_for_remote(addr, meta["remote_ip"])
                                self.state.count("restored_udp", {
                                    "event": "restore",
                                    "app": meta.get("app"),
                                    "target": f"{meta['remote_ip']}:{meta['remote_port']}",
                                })
                        elif self.udp_proxy_port > 0 and int(parsed["dst_port"]) != self.udp_proxy_port and _is_global_target(parsed["dst_ip"]):
                            meta = self._lookup_flow(parsed)
                            if not meta:
                                # No CONNECT/FLOW event for this exact 5-tuple — normal
                                # for ICE, which never connect()s. Fall back to the
                                # bind-only session (local port only, see
                                # _index_bind_payload); the packet's own destination
                                # below still carries the real candidate address.
                                meta = self._lookup_session("udp", parsed["src_ip"], parsed["src_port"])
                            if meta:
                                if meta.get("app_family") == "telegram" and not self._is_telegram_target(parsed["dst_ip"]):
                                    # Зеркало TCP-ветки выше: `continue` дропал
                                    # датаграмму, а прямой выпуск раскрыл бы
                                    # настоящий IP в P2P-звонке. Ведём в общий
                                    # UDP-прокси и считаем отдельно.
                                    self.state.count("telegram_offlist_udp")
                                # Same rule as the TCP branch above: rewrite to
                                # the packet's own local interface, never to
                                # 127.0.0.1. A datagram with src=<LAN ip> and
                                # dst=127.0.0.1 reinjected on a non-loopback
                                # interface is dropped by the Windows stack as a
                                # martian, so the proxy never sees it and voice
                                # traffic dies silently.
                                proxy_host = str(parsed.get("src_ip") or "").strip() or "127.0.0.1"
                                modified = _rewrite_ipv4_udp(
                                    packet,
                                    dst_ip=proxy_host,
                                    dst_port=self.udp_proxy_port,
                                )
                                recalc = True
                                send_addr = _as_local_proxy_inbound(addr)
                                self.state.count("redirected_udp", {
                                    "event": "redirect",
                                    "app": meta.get("app"),
                                    "target": f"{parsed['dst_ip']}:{parsed['dst_port']}",
                                })
                                self.map.put(parsed["src_ip"], parsed["src_port"], {
                                    "target_host": parsed["dst_ip"],
                                    "target_port": parsed["dst_port"],
                                    "app_id": meta.get("exe") or "",
                                    "app_family": meta.get("app_family") or "",
                                    "process_id": int(meta.get("pid") or 0),
                                    "preferred_egress": int(meta.get("preferred_egress") or 1),
                                    "service_port": int(self.udp_proxy_port),
                                    "source": "windivert",
                                }, protocol="udp")
                                log_key = f"udp|{meta.get('app')}|{parsed['dst_ip']}:{parsed['dst_port']}"
                                if self._should_log(log_key):
                                    self.log(
                                        f"[NovaDivert][Redirect] udp app={meta.get('app')} "
                                        f"{parsed['src_ip']}:{parsed['src_port']} -> {parsed['dst_ip']}:{parsed['dst_port']} "
                                        f"via {proxy_host}:{self.udp_proxy_port}"
                                    )
                                # Keep the session's remote pointed at whichever
                                # candidate this app most recently sent to — same
                                # last-write-wins rule _index_flow_payload already
                                # applies to _sessions, so the proxy->app restore
                                # branch above (keyed the same way) spoofs the right
                                # source instead of an empty or stale one.
                                with self._flow_lock:
                                    session = self._sessions.get(("udp", str(parsed["src_ip"]).lower(), int(parsed["src_port"])))
                                    if session is not None:
                                        session["remote_ip"] = parsed["dst_ip"]
                                        session["remote_port"] = parsed["dst_port"]
                            else:
                                self.state.count("bypassed_udp")
                self.api.send(handle, modified, send_addr, recalc=recalc)
        except Exception as exc:
            if isinstance(exc, OSError) and getattr(exc, "winerror", None) == ERROR_ACCESS_DENIED:
                self.state.set_handle("network", f"access-denied: {exc}")
                self.state.set_meta("requires_admin", True)
                self.state.set_meta("last_error", "access denied")
            else:
                self.state.set_handle("network", f"error: {exc}")
                self.state.set_meta("last_error", str(exc))
            self.log(f"[NovaDivert][Redirect] network worker-error: {exc}")
        finally:
            if handle:
                self.api.shutdown(handle)
                self.api.close(handle)
                with contextlib.suppress(ValueError):
                    self._handles.remove(handle)
            status = str(self.state.snapshot().get("handles", {}).get("network", ""))
            if not (status.startswith("error:") or status.startswith("access-denied:")):
                self.state.set_handle("network", "closed")

    def _state_worker(self):
        while not self._stop_event.wait(1.0):
            with contextlib.suppress(Exception):
                self.write_state()

    def run(self):
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        if CappedLog is not None:
            # truncate=True — лог за этот запуск, а не за все прошлые.
            self._log_sink = CappedLog(self.log_path, truncate=True)
        else:
            with open(self.log_path, "w", encoding="utf-8", newline="") as f:
                f.write("")
        self.log("[NovaDivert][Redirect] starting.")
        # Именно здесь, а не в __init__: run() парой строк выше усекает этот же
        # файл режимом "w", поэтому предупреждение, написанное из конструктора,
        # стиралось до того, как его кто-либо увидел. Диагностика, добавленная в
        # 1.36.1 ровно для этого случая, была недостижима — нашлось при разборе
        # захвата с чистой ВМ.
        #
        # Пустой список адресов Telegram превращает КАЖДЫЙ поток клиента в
        # «нетелеграмовский» и уводит его мимо релея; распознать это состояние
        # иначе как по счётчикам было нельзя.
        if not self._telegram_networks:
            self.log(
                "[NovaDivert][Redirect] ВНИМАНИЕ: список адресов Telegram пуст "
                f"({_data_file('ip', 'telegram.txt')}). Весь трафик Telegram пойдёт мимо релея."
            )
        with contextlib.suppress(Exception):
            elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
            self.state.set_meta("elevated", elevated)
            self.log(f"[NovaDivert][Redirect] elevated={int(elevated)}.")
        self._threads = [
            threading.Thread(target=self._network_worker, daemon=True, name="NovaDivertRedirectNetwork"),
            threading.Thread(target=self._flow_worker, args=("flow", WINDIVERT_LAYER_FLOW, WINDIVERT_REDIRECT_EVENT_PRIORITY), daemon=True, name="NovaDivertRedirectFlow"),
            threading.Thread(target=self._flow_worker, args=("socket", WINDIVERT_LAYER_SOCKET, WINDIVERT_REDIRECT_EVENT_PRIORITY + 1), daemon=True, name="NovaDivertRedirectSocket"),
            threading.Thread(target=self._state_worker, daemon=True, name="NovaDivertRedirectState"),
        ]
        for thread in self._threads:
            thread.start()
        deadline = time.time() + 2.5
        while time.time() < deadline and not self._stop_event.is_set():
            snapshot = self.state.snapshot()
            if snapshot.get("ready"):
                break
            statuses = list((snapshot.get("handles") or {}).values())
            if statuses and all(str(x).startswith("error:") or str(x).startswith("access-denied:") for x in statuses):
                break
            time.sleep(0.1)
        with contextlib.suppress(Exception):
            self.write_state()
        if not self.state.snapshot().get("ready"):
            self.log("[NovaDivert][Redirect] not ready; stopping.")
            self.stop()
            return
        try:
            while not self._stop_event.wait(0.5):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self):
        self._stop_event.set()
        for handle in list(self._handles):
            self.api.shutdown(handle)
            self.api.close(handle)
        deadline = time.time() + 3.0
        for thread in self._threads:
            remaining = max(0.0, deadline - time.time())
            if remaining <= 0:
                break
            with contextlib.suppress(Exception):
                thread.join(timeout=remaining)
        with contextlib.suppress(Exception):
            self.write_state()
        self.log("[NovaDivert][Redirect] stopped.")


def _write_bootstrap_log(log_path, message):
    try:
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        with open(log_path, "a", encoding="utf-8", newline="") as f:
            f.write(f"{time.strftime('%H:%M:%S')} {message}\n")
    except Exception:
        pass


def main():
    parser = argparse.ArgumentParser(description="Nova WinDivert TCP/UDP redirect worker")
    parser.add_argument("--log", required=True)
    parser.add_argument("--state", required=True)
    parser.add_argument("--map", required=True)
    parser.add_argument("--tcp-proxy-port", type=int, default=17870)
    parser.add_argument("--udp-proxy-port", type=int, default=17871)
    parser.add_argument("--telegram-relay-port", type=int, default=1372)
    parser.add_argument("--filter", default=NETWORK_FILTER)
    args = parser.parse_args()
    try:
        _write_bootstrap_log(args.log, "[NovaDivert][Redirect] bootstrap.")
        RedirectService(
            log_path=args.log,
            state_path=args.state,
            map_path=args.map,
            tcp_proxy_port=args.tcp_proxy_port,
            udp_proxy_port=args.udp_proxy_port,
            telegram_relay_port=args.telegram_relay_port,
            filter_text=args.filter,
        ).run()
        return 0
    except Exception:
        _write_bootstrap_log(args.log, "[NovaDivert][Redirect] fatal:")
        for line in traceback.format_exc().splitlines():
            _write_bootstrap_log(args.log, line)
        return 1


if __name__ == "__main__":
    sys.exit(main())
