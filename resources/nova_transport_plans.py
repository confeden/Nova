import json
import os

import nova_native

ROUTING_GROUP_ALIASES = {
    "browser": "browser",
    "telegram": "telegram",
    "whatsapp": "whatsapp",
    "discord": "discord",
    "games": "games",
    "poe": "games",
    "obs": "obs",
    "games-steam-direct": "games",
    "spotify": "spotify",
    "ai_apps": "ai_apps",
    "claude": "ai_apps",
}
ROUTING_MODE_VALUES = {"auto", "warp", "opera", "direct"}
PINNED_EGRESS_BY_MODE = {"warp": "warp-socks", "opera": "opera-http"}
PINNED_EGRESS_APPS = {"telegram"}


def _safe_bool(value):
    try:
        return bool(value)
    except Exception:
        return False


def _routing_settings_path():
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        roots = (os.path.dirname(here), here, os.path.dirname(os.path.dirname(here)))
        for root in roots:
            if not root:
                continue
            for candidate in (
                os.path.join(root, "temp", "routing_settings.json"),
                os.path.join(root, "routing_settings.json"),
            ):
                if os.path.exists(candidate):
                    return candidate
        return ""
    except Exception:
        return ""


def _load_routing_settings():
    path = _routing_settings_path()
    if not path or not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}


def _normalize_mode(value, default="auto"):
    return nova_native.call("normalize_route_mode", {"value": str(value or ""), "default": str(default or "auto")})


def _browser_mode_from_legacy_pac(payload):
    return nova_native.call("browser_mode_from_legacy_pac", {"payload": payload if isinstance(payload, dict) else None})


def pinned_egress_label(app_key):
    app = ROUTING_GROUP_ALIASES.get(str(app_key or "").strip().lower(), "browser")
    if app not in PINNED_EGRESS_APPS:
        return ""
    return nova_native.call("pinned_egress_label", {"app_key": app, "settings": _load_routing_settings()})


def _get_app_route_mode(app_key):
    payload = _load_routing_settings()
    key = ROUTING_GROUP_ALIASES.get(str(app_key or "").strip().lower(), "browser")
    routes = payload.get("routes") if isinstance(payload, dict) else {}
    if not isinstance(routes, dict):
        routes = {}
    if routes:
        mode = _normalize_mode(routes.get(key), "auto")
        if key != "browser" and mode == "auto":
            mode = _normalize_mode(routes.get("browser"), "auto")
        return mode
    legacy_apps = payload.get("apps") if isinstance(payload, dict) else {}
    if isinstance(legacy_apps, dict):
        mode = _normalize_mode(legacy_apps.get(key), "auto")
        if key != "browser" and mode == "auto":
            return _browser_mode_from_legacy_pac(payload)
        return mode
    return _browser_mode_from_legacy_pac(payload) if key != "browser" else "auto"


def _reorder_labels(mode, default_labels):
    return list(nova_native.call("reorder_labels", {
        "mode": str(mode or "auto"),
        "labels": [str(item or "") for item in (default_labels or ())],
    }))


def build_public_tcp_upstream_attempts(
    *,
    warp_manager=None,
    opera_proxy_manager=None,
    include_direct=True,
    warp_timeout=1.2,
    opera_timeout=1.0,
    secondary=None,
):
    attempts = []
    secondary = secondary if isinstance(secondary, dict) else None
    secondary_kind = str((secondary or {}).get("kind") or "").strip().lower()
    secondary_is_tor = secondary_kind == "tor"
    secondary_is_managed = bool(secondary) and secondary_kind in ("tor", "profile")

    try:
        if warp_manager is not None:
            warp_port = int(getattr(warp_manager, "port", 1370) or 1370)
            warp_connected = bool(getattr(warp_manager, "is_connected", False))
            tester = getattr(warp_manager, "_test_socks5_internet", None)
            warp_ok = bool(warp_connected and callable(tester) and tester(warp_port, timeout=float(warp_timeout)))
            if warp_ok:
                backend = str(getattr(warp_manager, "active_backend", "") or "").strip().lower()
                if backend == "opera":
                    attempts.append({
                        "kind": "http", "host": "127.0.0.1", "port": 1371,
                        "label": "warp-socks", "egress": "opera", "timeout": max(float(warp_timeout), 3.0),
                    })
                elif backend == "tor":
                    attempts.append({
                        "kind": "socks5", "host": "127.0.0.1", "port": 1375,
                        "label": "warp-socks", "egress": "tor", "timeout": max(float(warp_timeout), 10.0),
                    })
                else:
                    attempts.append({
                        "kind": "socks5", "host": "127.0.0.1", "port": warp_port,
                        "label": "warp-socks", "timeout": float(warp_timeout),
                    })
    except Exception:
        pass

    if secondary_is_managed:
        if secondary.get("ready"):
            default_port = 1378 if secondary_is_tor else 1373
            floor = 10.0 if secondary_is_tor else 6.0
            attempts.append({
                "kind": "http",
                "host": "127.0.0.1",
                "port": int(secondary.get("http_port") or default_port),
                "label": "opera-http",
                "egress": secondary_kind,
                "timeout": max(float(opera_timeout), floor),
            })
    try:
        if opera_proxy_manager is not None and not secondary_is_managed and secondary_kind != "off":
            port_open = _safe_bool(getattr(opera_proxy_manager, "_is_port_open_local", lambda: False)())
            proxy_ok = (
                _safe_bool(getattr(opera_proxy_manager, "_is_http_proxy_alive", lambda timeout=1.0: False)(
                    timeout=float(opera_timeout)
                ))
                if port_open else False
            )
            if port_open and proxy_ok:
                attempts.append({
                    "kind": "http",
                    "host": "127.0.0.1",
                    "port": int(getattr(opera_proxy_manager, "port", 1371) or 1371),
                    "label": "opera-http",
                    "timeout": float(opera_timeout),
                })
    except Exception:
        pass

    if include_direct:
        attempts.append({"kind": "direct", "label": "direct"})
    return attempts


def build_public_app_transport_plan(
    app_key,
    *,
    warp_manager=None,
    opera_proxy_manager=None,
    secondary=None,
):
    route_mode = _get_app_route_mode(app_key)
    normalized_app = ROUTING_GROUP_ALIASES.get(str(app_key or "").strip().lower(), "browser")
    include_direct = not (normalized_app == "telegram" and route_mode != "direct")
    attempts = build_public_tcp_upstream_attempts(
        warp_manager=warp_manager,
        opera_proxy_manager=opera_proxy_manager,
        include_direct=include_direct,
        secondary=secondary,
    )
    by_label = {
        str((attempt or {}).get("label") or (attempt or {}).get("kind") or "").strip().lower(): attempt
        for attempt in attempts
        if isinstance(attempt, dict)
    }
    ordered_labels = _reorder_labels(
        route_mode,
        [str((attempt or {}).get("label") or (attempt or {}).get("kind") or "").strip().lower() for attempt in attempts],
    )
    ordered_attempts = [dict(by_label[label]) for label in ordered_labels if label in by_label]
    if ordered_attempts:
        attempts = ordered_attempts
    pin = pinned_egress_label(normalized_app)
    if pin:
        attempts = [dict(by_label[pin])] if pin in by_label else []
    return {
        "app": normalized_app,
        "tcp_attempts": attempts,
        "tcp_chain": [str(item.get("label") or item.get("kind") or "unknown") for item in attempts],
    }
