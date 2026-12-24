"""Two VPN slots: the primary egress and the secondary reserve, backed by Rust `nova_native`."""

import json
import os
import threading
import time

import nova_native

__all__ = [
    "HOME_COUNTRY", "is_foreign_country", "AI_BLOCKED_COUNTRIES", "is_ai_safe_country",
    "ai_apps_auto_slots", "ai_apps_auto_slots_from_state", "ai_apps_direct_allowed",
    "normalize_country", "order_countries",
    "PRIMARY_AUTO", "PRIMARY_PROTON", "PRIMARY_NOVA", "PRIMARY_CF_AWG", "PRIMARY_CF_MASQUE",
    "PRIMARY_OPERA", "PRIMARY_TOR", "PRIMARY_CUSTOM", "PRIMARY_VLESS", "PRIMARY_CF_WARP",
    "NOVA_LIST_SUBSCRIPTION", "PRIMARY_CHOICES", "PRIMARY_IMPORTED_CHOICES",
    "PRIMARY_CHIPS", "SECONDARY_CHIPS",
    "PRIMARY_MENU_LABELS", "PRIMARY_PILL_LABELS",
    "GROUP_BY_PRIMARY", "primary_kind_of_group", "proton_country_of",
    "normalize_primary_country", "normalize_proton_port",
    "primary_choice_from_selection", "selection_for_primary", "primary_indicator_label",
    "primary_ports", "primary_pac_tokens", "primary_attempt",
    "SECONDARY_OFF", "SECONDARY_AUTO", "SECONDARY_OPERA", "SECONDARY_TOR", "SECONDARY_PROFILE",
    "SECONDARY_MODES", "SECONDARY_MENU_LABELS", "SECONDARY_PROFILE_KEY",
    "RING_NOVA", "RING_CUSTOM_OWN", "AUTO_GROUP_BUDGET_SEC", "AUTO_MODE_BUDGET_SEC",
    "SECONDARY_PILL_CHOICES", "OPERA_REGIONS", "TOR_ENTRY_AUTO", "TOR_ENTRIES", "TOR_AUTO_ATTEMPTS",
    "normalize_tor_entry", "normalize_opera_region", "normalize_secondary_mode",
    "normalize_secondary_block", "normalize_secondary_kind", "normalize_secondary_profile_block",
    "secondary_choice", "secondary_profile_choice", "secondary_pill_key",
    "secondary_choice_for_pill", "secondary_pill_target",
    "secondary_needed", "secondary_auto_should_defer_startup",
    "secondary_attempts", "secondary_indicator_label", "secondary_ports",
    "selector_spec",
    "OPERA_HTTP_PORT", "TOR_SOCKS_PORT", "TOR_HTTP_PORT", "PRIMARY_SOCKS_PORT",
    "SECONDARY_PROFILE_SOCKS_PORT", "SECONDARY_PROFILE_HTTP_PORT", "NOVA_PORT_BAND", "NOVA_PORTS",
    "EGRESS_STATE_FILENAME", "egress_state_path", "make_egress_state", "normalize_egress_state",
    "write_egress_state", "read_egress_state", "EgressStateCache",
    "eu_route_slots", "ru_route_slots", "secondary_pac_tokens", "secondary_http_attempt",
    "YOUTUBE_ROUTE_FOLLOWERS", "route_chain", "browser_auto_slots", "filter_profile_rows",
    "LAST_FILENAME", "last_path", "load_last", "remember_primary", "remember_secondary",
]

HOME_COUNTRY = "RU"
AI_BLOCKED_COUNTRIES = ("RU", "BY")

PRIMARY_AUTO = "auto"
PRIMARY_PROTON = "proton"
PRIMARY_NOVA = "nova"
PRIMARY_CF_AWG = "cf_awg"
PRIMARY_CF_MASQUE = "cf_masque"
PRIMARY_OPERA = "opera"
PRIMARY_TOR = "tor"
PRIMARY_CUSTOM = "custom"
PRIMARY_VLESS = "vless"
PRIMARY_CF_WARP = "cf_warp"
NOVA_LIST_SUBSCRIPTION = "nova-list"

PRIMARY_CHOICES = (
    PRIMARY_AUTO,
    PRIMARY_PROTON,
    PRIMARY_NOVA,
    PRIMARY_CF_AWG,
    PRIMARY_CF_MASQUE,
    PRIMARY_OPERA,
    PRIMARY_TOR,
    PRIMARY_CUSTOM,
)
PRIMARY_IMPORTED_CHOICES = (PRIMARY_VLESS, PRIMARY_CUSTOM)

PRIMARY_CHIPS = (
    (PRIMARY_AUTO, "АВТО"),
    (PRIMARY_PROTON, "PROTON"),
    (PRIMARY_NOVA, "NOVA"),
    (PRIMARY_CF_AWG, "WARP"),
    (PRIMARY_CF_MASQUE, "MASQUE"),
    (PRIMARY_OPERA, "OPERA"),
    (PRIMARY_TOR, "TOR"),
    (PRIMARY_CUSTOM, "CUSTOM"),
)

SECONDARY_OFF = "off"
SECONDARY_AUTO = "auto"
SECONDARY_OPERA = "opera"
SECONDARY_TOR = "tor"
SECONDARY_PROFILE = "profile"
SECONDARY_MODES = (SECONDARY_OFF, SECONDARY_AUTO, SECONDARY_OPERA, SECONDARY_TOR, SECONDARY_PROFILE)

SECONDARY_CHIPS = (
    (SECONDARY_OFF, "ВЫКЛ"),
    (SECONDARY_AUTO, "АВТО"),
    (PRIMARY_PROTON, "PROTON"),
    (PRIMARY_NOVA, "NOVA"),
    (PRIMARY_CF_AWG, "WARP"),
    (PRIMARY_OPERA, "OPERA"),
    (PRIMARY_TOR, "TOR"),
    (PRIMARY_CUSTOM, "CUSTOM"),
)

PRIMARY_MENU_LABELS = {
    PRIMARY_AUTO: "Авто",
    PRIMARY_PROTON: "Proton",
    PRIMARY_NOVA: "Nova",
    PRIMARY_CF_AWG: "Cloudflare AWG",
    PRIMARY_CF_MASQUE: "Cloudflare MASQUE",
    PRIMARY_OPERA: "Opera",
    PRIMARY_TOR: "Tor",
    PRIMARY_VLESS: "VLESS",
    PRIMARY_CUSTOM: "Custom profiles",
}
PRIMARY_PILL_LABELS = {
    PRIMARY_AUTO: "Авто",
    PRIMARY_PROTON: "Proton",
    PRIMARY_NOVA: "Nova",
    PRIMARY_CF_AWG: "WARP",
    PRIMARY_CF_MASQUE: "MASQUE",
    PRIMARY_OPERA: "Opera",
    PRIMARY_TOR: "Tor",
    PRIMARY_VLESS: "VLESS",
    PRIMARY_CUSTOM: "Свои",
}
SECONDARY_MENU_LABELS = {
    SECONDARY_OFF: "Выкл",
    SECONDARY_AUTO: "Авто",
    SECONDARY_OPERA: "Opera",
    SECONDARY_TOR: "Tor",
    SECONDARY_PROFILE: "Свой профиль",
}

OPERA_REGIONS = ("EU", "US", "AS")
SECONDARY_PILL_CHOICES = (
    ("off", "Выкл"),
    ("auto", "Авто"),
    ("proton", "Proton"),
    ("nova", "Nova"),
    ("cf_awg", "WARP"),
    ("opera:EU", "Opera EU"),
    ("opera:US", "Opera US"),
    ("opera:AS", "Opera AS"),
    ("tor", "Tor"),
    ("profile", "Свой"),
)

TOR_ENTRY_AUTO = "auto"
TOR_ENTRIES = (
    ("auto", "Авто"),
    ("webtunnel", "WebTunnel"),
    ("obfs4", "obfs4"),
    ("snowflake", "Snowflake"),
    ("vanilla", "Vanilla"),
    ("direct", "Без мостов"),
)
TOR_AUTO_ATTEMPTS = ("webtunnel", "obfs4", "snowflake", "vanilla")

_GROUP_CLOUDFLARE = "AWG Cloudflare"
_GROUP_PROTON = "AWG Proton"
_GROUP_MASQUE = "MASQUE"
_GROUP_VLESS = "VLESS"
_GROUP_CUSTOM = "Custom"
GROUP_BY_PRIMARY = {
    PRIMARY_CF_AWG: _GROUP_CLOUDFLARE,
    PRIMARY_CF_MASQUE: _GROUP_MASQUE,
    PRIMARY_PROTON: _GROUP_PROTON,
    PRIMARY_VLESS: _GROUP_VLESS,
    PRIMARY_CUSTOM: _GROUP_CUSTOM,
}

RING_NOVA = "Nova"
RING_CUSTOM_OWN = "Custom~own"
AUTO_MODE_BUDGET_SEC = 120.0
AUTO_GROUP_BUDGET_SEC = AUTO_MODE_BUDGET_SEC
SECONDARY_PROFILE_KEY = "secondary_profile"

PAC_SERVER_PORT = 1369
PRIMARY_SOCKS_PORT = 1370
OPERA_HTTP_PORT = 1371
RELAY_PORT = 1372
SECONDARY_PROFILE_HTTP_PORT = 1373
TLS_TERMINATOR_PORT = 1374
TOR_SOCKS_PORT = 1375
UNLISTED_PROXY_PORT = 1376
PLANNED_WHATSAPP_RELAY_PORT = 1377
TOR_HTTP_PORT = 1378
SECONDARY_PROFILE_SOCKS_PORT = 1379
NOVA_PORT_BAND = (1369, 1379)
NOVA_PORTS = {
    PAC_SERVER_PORT: "pac-server",
    PRIMARY_SOCKS_PORT: "primary-socks",
    OPERA_HTTP_PORT: "opera-http",
    RELAY_PORT: "telegram-relay",
    SECONDARY_PROFILE_HTTP_PORT: "secondary-http",
    TLS_TERMINATOR_PORT: "tls-terminator",
    TOR_SOCKS_PORT: "tor-socks",
    PLANNED_WHATSAPP_RELAY_PORT: "whatsapp-relay-reserved",
    UNLISTED_PROXY_PORT: "unlisted-decision-proxy",
    TOR_HTTP_PORT: "tor-http",
    SECONDARY_PROFILE_SOCKS_PORT: "secondary-socks",
}

EGRESS_STATE_FILENAME = "vpn-egress.json"
EGRESS_FOREIGN_TRUST_SEC = 15 * 60
YOUTUBE_ROUTE_FOLLOWERS = ("lh3.googleusercontent.com",)
LAST_FILENAME = "vpn-last.json"
_LAST_LOCK = threading.Lock()


def normalize_country(value):
    return nova_native.call("normalize_country", {"value": str(value or "")})


def is_foreign_country(value):
    return bool(nova_native.call("is_foreign_country", {"value": str(value or "")}))


def is_ai_safe_country(value):
    return bool(nova_native.call("is_ai_safe_country", {"value": str(value or "")}))


def order_countries(codes):
    return list(nova_native.call("order_countries", {"codes": [str(c or "") for c in (codes or ())]}))


def primary_kind_of_group(group):
    return nova_native.call("primary_kind_of_group", {"group": str(group or "")})


def proton_country_of(name):
    return nova_native.call("proton_country_of", {"name": str(name or "")})


def normalize_primary_country(value):
    return normalize_country(value)


def normalize_proton_port(value):
    return nova_native.call("normalize_proton_port", {"value": value})


def primary_choice_from_selection(selection):
    out = dict(nova_native.call("primary_choice_from_selection", {
        "selection": selection if isinstance(selection, dict) else None,
    }))
    if "opera_region" in out and "region" not in out:
        out["region"] = out["opera_region"]
    if "tor_entry" in out and "entry" not in out:
        out["entry"] = out["tor_entry"]
    return out


def selection_for_primary(kind, country="", profile="", port=None, region="", entry=""):
    return nova_native.call("selection_for_primary", {
        "kind": str(kind or ""),
        "country": str(country or ""),
        "profile": str(profile or ""),
        "port": port,
        "region": str(region or ""),
        "entry": str(entry or ""),
    })


def primary_indicator_label(backend, profile_id, connected, choice_kind=PRIMARY_AUTO, protocol="", region=""):
    return nova_native.call("primary_indicator_label", {
        "backend": str(backend or ""),
        "profile_id": str(profile_id or ""),
        "connected": bool(connected),
        "choice_kind": str(choice_kind or PRIMARY_AUTO),
        "protocol": str(protocol or ""),
        "region": str(region or ""),
    })


def primary_ports(kind_or_backend):
    return nova_native.call("primary_ports", {"kind": str(kind_or_backend or "")})


def primary_pac_tokens(kind_or_backend, http_port=None, socks_port=None):
    return list(nova_native.call("primary_pac_tokens", {
        "kind": str(kind_or_backend or ""),
        "http_port": http_port,
        "socks_port": socks_port,
    }))


def primary_attempt(state, timeout=2.5, first_byte_timeout=1.4):
    return nova_native.call("primary_attempt", {
        "state": state if isinstance(state, dict) else {},
        "timeout": float(timeout),
        "first_byte_timeout": float(first_byte_timeout),
    })


def normalize_secondary_kind(value):
    return nova_native.call("normalize_secondary_kind", {"value": str(value or "")})


def normalize_tor_entry(value):
    return nova_native.call("normalize_tor_entry", {"value": str(value or "")})


def normalize_opera_region(value, default="EU"):
    return nova_native.call("normalize_opera_region", {"value": str(value or ""), "default": str(default or "EU")})


def normalize_secondary_mode(value):
    return nova_native.call("normalize_secondary_mode", {"value": str(value or "")})


def normalize_secondary_block(block):
    return nova_native.call("normalize_secondary_block", {"block": block})


def normalize_secondary_profile_block(block):
    return nova_native.call("normalize_secondary_profile_block", {"block": block if isinstance(block, dict) else None})


def secondary_choice(settings):
    return nova_native.call("secondary_choice", {"settings": settings if isinstance(settings, dict) else None})


def secondary_profile_choice(choice):
    payload = dict(choice) if isinstance(choice, dict) else {}
    return normalize_secondary_profile_block({**payload, "group": payload.get("profile_group")})


def secondary_pill_key(choice):
    return nova_native.call("secondary_pill_key", {"choice": choice if isinstance(choice, dict) else None})


def secondary_pill_target(pill_key, current=None):
    res = nova_native.call("secondary_choice_for_pill", {
        "pill_key": str(pill_key or ""),
        "current": current if isinstance(current, dict) else None,
    })
    return res["mode"], res["opera_region"], res.get("profile_group", "")


def secondary_choice_for_pill(pill_key, current=None):
    mode, region, _group = secondary_pill_target(pill_key, current)
    return mode, region


def secondary_needed(secondary_mode, primary_up, primary_foreign, primary_kind="", primary_country="", routes=None):
    return bool(nova_native.call("secondary_needed", {
        "secondary_mode": str(secondary_mode or "auto"),
        "primary_up": bool(primary_up),
        "primary_foreign": bool(primary_foreign),
        "primary_kind": str(primary_kind or ""),
        "primary_country": str(primary_country or ""),
        "routes": dict(routes) if isinstance(routes, dict) else {},
    }))


def secondary_auto_should_defer_startup(secondary_mode, primary_choice_kind, routes=None):
    return bool(nova_native.call("secondary_auto_should_defer_startup", {
        "secondary_mode": str(secondary_mode or "auto"),
        "primary_choice_kind": str(primary_choice_kind or "auto"),
        "routes": dict(routes) if isinstance(routes, dict) else {},
    }))


def secondary_attempts(choice, last=None, primary_kind=""):
    rows = nova_native.call("secondary_attempts", {
        "choice": choice if isinstance(choice, dict) else None,
        "last": last if isinstance(last, dict) else None,
        "primary_kind": str(primary_kind or ""),
    })
    return [tuple(pair) for pair in rows]


def secondary_indicator_label(kind, region="", standby=False):
    return nova_native.call("secondary_indicator_label", {
        "kind": str(kind or ""),
        "region": str(region or ""),
        "standby": bool(standby),
    })


def secondary_ports(kind):
    return nova_native.call("secondary_ports", {"kind": str(kind or "")})


def selector_spec():
    return nova_native.call("selector_spec")


def secondary_pac_tokens(kind, http_port=None, socks_port=None):
    return list(nova_native.call("secondary_pac_tokens", {
        "kind": str(kind or ""),
        "http_port": http_port,
        "socks_port": socks_port,
    }))


def secondary_http_attempt(state, timeout=3.0, first_byte_timeout=2.4):
    return nova_native.call("secondary_http_attempt", {
        "state": state if isinstance(state, dict) else {},
        "timeout": float(timeout),
        "first_byte_timeout": float(first_byte_timeout),
    })


def ai_apps_auto_slots(*, primary_up, primary_country, secondary_up, secondary_country, secondary_kind=""):
    return list(nova_native.call("ai_apps_auto_slots", {
        "primary_up": bool(primary_up),
        "primary_country": str(primary_country or ""),
        "secondary_up": bool(secondary_up),
        "secondary_country": str(secondary_country or ""),
        "secondary_kind": str(secondary_kind or ""),
    }))


def ai_apps_auto_slots_from_state(state):
    return list(nova_native.call("ai_apps_auto_slots_from_state", {"state": state if isinstance(state, dict) else {}}))


def ai_apps_direct_allowed(state):
    return bool(isinstance(state, dict) and state.get("fresh") and state.get("dns_ai"))


def eu_route_slots(primary_foreign):
    return ["primary", "secondary"] if primary_foreign else ["secondary"]


def ru_route_slots():
    return ["primary", "secondary"]


def browser_auto_slots(*, primary_up, secondary_up, primary_foreign, secondary_foreign):
    res = nova_native.call("browser_auto_slots", {
        "primary_up": bool(primary_up),
        "secondary_up": bool(secondary_up),
        "primary_foreign": bool(primary_foreign),
        "secondary_foreign": bool(secondary_foreign),
    })
    return res["main"], res["second"]


def route_chain(slots, *, primary_up, secondary_up, primary_tokens, secondary_tokens, last_resort):
    return nova_native.call("route_chain", {
        "slots": list(slots or ()),
        "primary_up": bool(primary_up),
        "secondary_up": bool(secondary_up),
        "primary_tokens": str(primary_tokens or ""),
        "secondary_tokens": str(secondary_tokens or ""),
        "last_resort": str(last_resort or "DIRECT"),
    })


def filter_profile_rows(rows, query):
    res = nova_native.call("filter_profile_rows", {
        "rows": [[str(r[0]), str(r[1])] for r in (rows or ())],
        "query": str(query or ""),
    })
    return [tuple(pair) for pair in res]


def egress_state_path(base_dir):
    return os.path.join(str(base_dir), "temp", EGRESS_STATE_FILENAME)


def make_egress_state(*, primary_up, primary_kind="", primary_label="", primary_country="",
                      secondary_up, secondary_kind=SECONDARY_OPERA, secondary_label="",
                      secondary_country="", secondary_needed=True, dns_ai=False, now=None):
    return nova_native.call("make_egress_state", {
        "primary_up": bool(primary_up),
        "primary_kind": str(primary_kind or ""),
        "primary_label": str(primary_label or ""),
        "primary_country": str(primary_country or ""),
        "secondary_up": bool(secondary_up),
        "secondary_kind": str(secondary_kind or SECONDARY_OPERA),
        "secondary_label": str(secondary_label or ""),
        "secondary_country": str(secondary_country or ""),
        "secondary_needed": bool(secondary_needed),
        "dns_ai": bool(dns_ai),
        "now": float(time.time() if now is None else now),
    })


def normalize_egress_state(payload, now=None):
    return nova_native.call("normalize_egress_state", {
        "payload": payload if isinstance(payload, dict) else None,
        "now": float(time.time() if now is None else now),
    })


def write_egress_state(path, state):
    path = str(path)
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    data = json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True)
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(data)
    last_error = None
    for _ in range(10):
        try:
            os.replace(tmp, path)
            return
        except PermissionError as exc:
            last_error = exc
            time.sleep(0.05)
    try:
        os.remove(tmp)
    except OSError:
        pass
    raise last_error


def read_egress_state(path, now=None):
    try:
        with open(str(path), "rb") as handle:
            payload = json.loads(handle.read(65536).decode("utf-8-sig"))
    except (OSError, ValueError):
        payload = None
    return normalize_egress_state(payload, now=now)


class EgressStateCache:
    """mtime-cached reader for helper processes."""

    def __init__(self, path, min_interval=1.0):
        self.path = str(path)
        self.min_interval = float(min_interval)
        self._lock = threading.Lock()
        self._checked_at = -1e9
        self._mtime = None
        self._raw = None

    def get(self, now=None):
        mono = time.monotonic()
        with self._lock:
            if mono - self._checked_at >= self.min_interval:
                self._checked_at = mono
                try:
                    mtime = os.stat(self.path).st_mtime
                except OSError:
                    mtime = None
                if mtime != self._mtime:
                    self._mtime = mtime
                    self._raw = None
                    if mtime is not None:
                        try:
                            with open(self.path, "rb") as handle:
                                self._raw = json.loads(handle.read(65536).decode("utf-8-sig"))
                        except (OSError, ValueError):
                            self._raw = None
            raw = self._raw
        return normalize_egress_state(raw, now=now)


def last_path(base_dir):
    return os.path.join(str(base_dir), "temp", LAST_FILENAME)


def load_last(base_dir):
    try:
        with open(last_path(base_dir), "rb") as handle:
            payload = json.loads(handle.read(65536).decode("utf-8-sig"))
    except (OSError, ValueError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    primary = payload.get("primary") if isinstance(payload.get("primary"), dict) else {}
    secondary = payload.get("secondary") if isinstance(payload.get("secondary"), dict) else {}
    return {"primary": dict(primary), "secondary": dict(secondary)}


def _save_last(base_dir, mutate):
    with _LAST_LOCK:
        current = load_last(base_dir)
        mutate(current)
        payload = {"version": 1, "primary": current["primary"], "secondary": current["secondary"]}
        write_egress_state(last_path(base_dir), payload)
        return payload


def remember_primary(base_dir, kind, profile_id="", country="", now=None):
    entry = {
        "kind": str(kind or ""),
        "profile": str(profile_id or ""),
        "country": normalize_country(country),
        "at": round(float(time.time() if now is None else now), 3),
    }

    def mutate(current):
        current["primary"] = entry

    return _save_last(base_dir, mutate)


def remember_secondary(base_dir, kind, region="", entry="", profile="", now=None):
    kind = normalize_secondary_kind(kind)
    record = {
        "kind": kind,
        "region": normalize_opera_region(region) if kind == SECONDARY_OPERA else "",
        "entry": normalize_tor_entry(entry) if kind == SECONDARY_TOR else "",
        "profile": str(profile or "").strip() if kind == SECONDARY_PROFILE else "",
        "at": round(float(time.time() if now is None else now), 3),
    }

    def mutate(current):
        current["secondary"] = record

    return _save_last(base_dir, mutate)
