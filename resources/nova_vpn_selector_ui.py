"""Android-style tabbed VPN selector rendered directly on the main Tkinter canvas."""

import tkinter as tk
from PIL import Image, ImageChops, ImageDraw, ImageTk

import nova_native
import nova_profiles
import nova_proton
import nova_vpn_slots

__all__ = ["CanvasVpnSelector"]

_COLOR_PRIMARY_UP = "#8cd68c"
_COLOR_SECONDARY_UP = "#74b9ff"
_COLOR_TOR_UP = "#c792ea"
_COLOR_STANDBY = "#d6b868"
_UNSET = object()


def _mix_hex(c1, c2, ratio=0.5):
    try:
        r1, g1, b1 = int(c1[1:3], 16), int(c1[3:5], 16), int(c1[5:7], 16)
        r2, g2, b2 = int(c2[1:3], 16), int(c2[3:5], 16), int(c2[5:7], 16)
        r = max(0, min(255, round(r1 + (r2 - r1) * ratio)))
        g = max(0, min(255, round(g1 + (g2 - g1) * ratio)))
        b = max(0, min(255, round(b1 + (b2 - b1) * ratio)))
        return f"#{r:02x}{g:02x}{b:02x}"
    except Exception:
        return c1


def _hex_to_rgb(color):
    try:
        if isinstance(color, str) and color.startswith("#") and len(color) == 7:
            return (int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16))
    except ValueError:
        pass
    return (140, 214, 140)


def format_cf_selector_hint(kind, state):
    """Build the status/hint line under the WARP/MASQUE chip on the Primary tab."""
    st = state if isinstance(state, dict) else {}
    hint = str(st.get("primary_status_hint") or "").strip()
    if hint:
        return hint
    foreign_opt = bool(st.get("warp_foreign_exit", False))
    up = bool(st.get("primary_up", False))
    handoff = bool(st.get("primary_handoff", False))
    country = str(st.get("primary_country") or "").strip().upper()
    if up:
        if handoff:
            loc = f"выход {country}" if country else "проверяем страну…"
            return f"Зарубежный Cloudflare (MASQUE · handoff) · {loc}"
        if foreign_opt and country and nova_vpn_slots.is_foreign_country(country):
            return f"Зарубежный Cloudflare · выход {country}"
        if foreign_opt:
            loc = f"выход {country}" if country else "выход RU"
            fallback_base = "Cloudflare MASQUE" if kind == nova_vpn_slots.PRIMARY_CF_MASQUE else "Cloudflare WARP"
            return f"{fallback_base} · {loc} (handoff не прошёл)"
        base = "Cloudflare MASQUE (HTTP/3)" if kind == nova_vpn_slots.PRIMARY_CF_MASQUE else "Cloudflare AWG (AmneziaWG)"
        suffix = f"выход {country} · порт 1370" if country else "порт 1370"
        return f"{base} · {suffix}"
    if foreign_opt:
        return "Зарубежный Cloudflare (MASQUE handoff) · порт 1370"
    if kind == nova_vpn_slots.PRIMARY_CF_MASQUE:
        return "Cloudflare MASQUE (HTTP/3) · порт 1370"
    return "Cloudflare AWG (AmneziaWG) · порт 1370"


class CanvasVpnSelector:
    """Tabbed Primary | Secondary VPN selector with 2x4 chip grid and contextual sub-row."""

    def __init__(
        self,
        canvas,
        rect,
        theme,
        fonts,
        scale=1.0,
        scene=None,
        on_select_primary=None,
        on_select_secondary=None,
        on_next=None,
        on_menu=None,
        on_nova_scan=None,
        on_proton_refresh=None,
        on_open_profiles=None,
        on_pick_server=None,
        on_proton_port_menu=None,
        tag_prefix="vpn_selector",
    ):
        self.canvas = canvas
        self.rect = tuple(float(v) for v in rect)
        self.theme = dict(theme or {})
        self.fonts = dict(fonts or {})
        self.scale = float(scale or 1.0)
        self.scene = scene
        self.on_select_primary = on_select_primary
        self.on_select_secondary = on_select_secondary
        self.on_next = on_next
        self.on_menu = on_menu
        self.on_nova_scan = on_nova_scan
        self.on_proton_refresh = on_proton_refresh
        self.on_open_profiles = on_open_profiles
        self.on_pick_server = on_pick_server
        self.on_proton_port_menu = on_proton_port_menu
        self.tag_prefix = str(tag_prefix or "vpn_selector")

        self.active_tab = "primary"
        self._busy = {"primary": False, "secondary": False}
        self._hover_id = None
        self._active_plates = set()
        self._hit_items = []
        self._outline_cache = {}
        self._hit_image_cache = {}
        self._draw_images = []
        self._hover_images = []
        self._gpu_hot_handled = False
        self._legacy_regions = []
        self._canvas_leave_bind = None
        self._state = {
            "primary_choice": {"kind": nova_vpn_slots.PRIMARY_AUTO, "country": "", "profile": "", "port": None, "region": "EU", "entry": "auto"},
            "secondary_choice": {"mode": nova_vpn_slots.SECONDARY_AUTO, "opera_region": "EU", "tor_entry": "auto", "profile_group": "", "profile": "", "country": "", "port": None},
            "primary_up": False,
            "primary_label": "АВТО",
            "secondary_up": False,
            "secondary_state": "standby",
            "secondary_label": "ОЖИД.",
            "proton_countries": [],
            "nova_count": 0,
            "custom_count": 0,
        }
        try:
            self._canvas_leave_bind = self.canvas.bind("<Leave>", self._handle_canvas_leave, add="+")
        except tk.TclError:
            self._canvas_leave_bind = None
        self._redraw()

    def set_click_handler(self, handler):
        self.on_menu = handler

    def set_next_handler(self, handler):
        self.on_next = handler

    def set_rect(self, rect):
        norm = tuple(float(v) for v in rect)
        if norm != self.rect:
            self.rect = norm
            self._redraw()

    def move_to(self, _x, _y):
        return

    def set_tab(self, tab):
        tab = "secondary" if tab == "secondary" else "primary"
        if tab != self.active_tab:
            self.active_tab = tab
            self._hover_id = None
            self._redraw()

    def set_selector_state(self, state):
        if not isinstance(state, dict):
            return
        merged = dict(self._state)
        merged.update(state)
        if merged != self._state:
            self._state = merged
            self._redraw()

    def set_regions(self, regions):
        self._legacy_regions = list(regions or ())
        if not regions:
            return
        updates = {}
        for item in regions:
            if len(item) < 3:
                continue
            text, color, key = str(item[0]), str(item[1]), str(item[2])
            up = not text.endswith("...") and color != "#777777"
            clean = text[:-3] if text.endswith("...") else text
            if key == "primary":
                updates["primary_up"] = up
                updates["primary_label"] = clean
            elif key == "secondary":
                updates["secondary_up"] = up
                updates["secondary_label"] = clean
                if clean == "ВЫКЛ":
                    updates["secondary_state"] = "off"
                elif clean == "ОЖИД.":
                    updates["secondary_state"] = "standby"
                else:
                    updates["secondary_state"] = "active" if up else "pending"
        if updates:
            self.set_selector_state(updates)

    def stop_animation(self):
        return

    def set_busy(self, slot_key, busy):
        flag = bool(busy)
        if self._busy.get(slot_key) != flag:
            self._busy[slot_key] = flag
            self._redraw()

    def apply_theme(self, theme, fonts=None, scale=None):
        self.theme = dict(theme or self.theme)
        if fonts is not None:
            self.fonts = dict(fonts)
        if scale is not None:
            self.scale = float(scale or self.scale)
        self._redraw()

    def destroy(self):
        if self._canvas_leave_bind:
            try:
                self.canvas.unbind("<Leave>", self._canvas_leave_bind)
            except tk.TclError:
                pass
            self._canvas_leave_bind = None
        try:
            self.canvas.delete(self.tag_prefix)
            self.canvas.delete(self.tag_prefix + "_hover")
        except tk.TclError:
            pass
        if self.scene is not None:
            for plate in list(self._active_plates):
                self.scene.remove_plate(plate)
        self._active_plates.clear()
        self._hit_items.clear()
        self._outline_cache.clear()
        self._hit_image_cache.clear()
        self._draw_images.clear()
        self._hover_images.clear()

    def _font(self, role, size_delta=0, bold=False):
        spec = self.fonts.get(role) or self.fonts.get("body") or ("Segoe UI", 9)
        family = spec[0] if len(spec) >= 1 else "Segoe UI"
        size = int(spec[1]) if len(spec) >= 2 else 9
        size = max(7, size + size_delta)
        weight = "bold" if bold else (spec[2] if len(spec) >= 3 else "normal")
        return (family, size, weight)

    def _measure(self, text, font):
        try:
            return int(self.canvas.tk.call("font", "measure", font, str(text)))
        except Exception:
            return len(str(text)) * 7

    def _selected_secondary_chip(self):
        sec = self._state.get("secondary_choice") or {}
        mode = str(sec.get("mode") or nova_vpn_slots.SECONDARY_AUTO)
        if mode == nova_vpn_slots.SECONDARY_OFF:
            return nova_vpn_slots.SECONDARY_OFF
        if mode == nova_vpn_slots.SECONDARY_AUTO:
            return nova_vpn_slots.SECONDARY_AUTO
        if mode == nova_vpn_slots.SECONDARY_OPERA:
            return nova_vpn_slots.PRIMARY_OPERA
        if mode == nova_vpn_slots.SECONDARY_TOR:
            return nova_vpn_slots.PRIMARY_TOR
        grp = str(sec.get("profile_group") or "")
        if grp == nova_profiles.GROUP_PROTON:
            return nova_vpn_slots.PRIMARY_PROTON
        if grp == nova_vpn_slots.RING_NOVA:
            return nova_vpn_slots.PRIMARY_NOVA
        if grp == nova_profiles.GROUP_CLOUDFLARE:
            return nova_vpn_slots.PRIMARY_CF_AWG
        return nova_vpn_slots.PRIMARY_CUSTOM

    def _active_sub_kind(self):
        if self.active_tab == "primary":
            p = self._state.get("primary_choice") or {}
            kind = str(p.get("kind") or nova_vpn_slots.PRIMARY_AUTO)
            if kind == nova_vpn_slots.PRIMARY_VLESS:
                return nova_vpn_slots.PRIMARY_CUSTOM
            return kind
        sec_chip = self._selected_secondary_chip()
        return sec_chip

    def _trigger_primary(self, kind=None, country=None, profile=None, port=_UNSET, region=None, entry=None):
        p = dict(self._state.get("primary_choice") or {})
        k = kind if kind is not None else (p.get("kind") or nova_vpn_slots.PRIMARY_AUTO)
        cc = country if country is not None else (p.get("country") or "" if k == nova_vpn_slots.PRIMARY_PROTON else "")
        prof = profile if profile is not None else (p.get("profile") or "" if k in (nova_vpn_slots.PRIMARY_PROTON, nova_vpn_slots.PRIMARY_CUSTOM, nova_vpn_slots.PRIMARY_NOVA) else "")
        if kind is not None and kind != p.get("kind"):
            if k == nova_vpn_slots.PRIMARY_CUSTOM and prof.startswith(nova_profiles.GROUP_PROTON + "/"):
                prof = ""
            elif k != nova_vpn_slots.PRIMARY_PROTON:
                cc = ""
        pt = p.get("port") if port is _UNSET else port
        pt = nova_vpn_slots.normalize_proton_port(pt) if k == nova_vpn_slots.PRIMARY_PROTON else None
        reg = region if region is not None else (p.get("region") or "EU")
        ent = entry if entry is not None else (p.get("entry") or "auto")
        if k == nova_vpn_slots.PRIMARY_NOVA and kind == p.get("kind") and callable(self.on_nova_scan):
            self.on_nova_scan()
            return
        self._state["primary_choice"] = {
            "kind": k,
            "country": cc,
            "profile": prof,
            "port": pt,
            "region": reg,
            "entry": ent,
        }
        self._redraw()
        if callable(self.on_select_primary):
            self.on_select_primary(k, country=cc, profile=prof, port=pt, region=reg, entry=ent)

    def _trigger_secondary(self, chip_key=None, opera_region=None, tor_entry=None, country=None, port=_UNSET, profile_id=None):
        sec = dict(self._state.get("secondary_choice") or {})
        target = chip_key if chip_key is not None else self._selected_secondary_chip()
        reg = opera_region if opera_region is not None else (sec.get("opera_region") or "EU")
        ent = tor_entry if tor_entry is not None else (sec.get("tor_entry") or "auto")
        cc = country if country is not None else (sec.get("country") or "")
        pt = sec.get("port") if port is _UNSET else port
        pt = nova_vpn_slots.normalize_proton_port(pt) if target == nova_vpn_slots.PRIMARY_PROTON else None
        if target == nova_vpn_slots.PRIMARY_NOVA and chip_key == nova_vpn_slots.PRIMARY_NOVA and self._selected_secondary_chip() == nova_vpn_slots.PRIMARY_NOVA and callable(self.on_nova_scan):
            self.on_nova_scan()
            return
        sec_mode = (
            nova_vpn_slots.SECONDARY_OFF if target == nova_vpn_slots.SECONDARY_OFF
            else nova_vpn_slots.SECONDARY_AUTO if target == nova_vpn_slots.SECONDARY_AUTO
            else nova_vpn_slots.SECONDARY_OPERA if target == nova_vpn_slots.PRIMARY_OPERA
            else nova_vpn_slots.SECONDARY_TOR if target == nova_vpn_slots.PRIMARY_TOR
            else nova_vpn_slots.SECONDARY_PROFILE
        )
        sec_group = (
            nova_profiles.GROUP_PROTON if target == nova_vpn_slots.PRIMARY_PROTON
            else nova_vpn_slots.RING_NOVA if target == nova_vpn_slots.PRIMARY_NOVA
            else nova_profiles.GROUP_CLOUDFLARE if target == nova_vpn_slots.PRIMARY_CF_AWG
            else nova_profiles.GROUP_CUSTOM if target == nova_vpn_slots.PRIMARY_CUSTOM
            else ""
        )
        sec_pid = (
            (profile_id if profile_id is not None else sec.get("profile", ""))
            if sec_group in (nova_profiles.GROUP_PROTON, nova_vpn_slots.RING_NOVA, nova_profiles.GROUP_CUSTOM)
            else ""
        )
        self._state["secondary_choice"] = {
            "mode": sec_mode,
            "opera_region": reg,
            "tor_entry": ent,
            "profile_group": sec_group,
            "profile": sec_pid,
            "country": cc if sec_group == nova_profiles.GROUP_PROTON else "",
            "port": pt,
        }
        self._redraw()
        if not callable(self.on_select_secondary):
            return
        if target == nova_vpn_slots.SECONDARY_OFF:
            self.on_select_secondary(nova_vpn_slots.SECONDARY_OFF)
        elif target == nova_vpn_slots.SECONDARY_AUTO:
            self.on_select_secondary(nova_vpn_slots.SECONDARY_AUTO)
        elif target == nova_vpn_slots.PRIMARY_OPERA:
            self.on_select_secondary(nova_vpn_slots.SECONDARY_OPERA, region=reg)
        elif target == nova_vpn_slots.PRIMARY_TOR:
            self.on_select_secondary(nova_vpn_slots.SECONDARY_TOR, entry=ent)
        elif target == nova_vpn_slots.PRIMARY_PROTON:
            self.on_select_secondary(nova_vpn_slots.SECONDARY_PROFILE, profile_group=nova_profiles.GROUP_PROTON, profile_id=sec_pid, country=cc, port=pt)
        elif target == nova_vpn_slots.PRIMARY_NOVA:
            self.on_select_secondary(nova_vpn_slots.SECONDARY_PROFILE, profile_group=nova_vpn_slots.RING_NOVA, profile_id=sec_pid)
        elif target == nova_vpn_slots.PRIMARY_CF_AWG:
            self.on_select_secondary(nova_vpn_slots.SECONDARY_PROFILE, profile_group=nova_profiles.GROUP_CLOUDFLARE, profile_id="")
        else:
            self.on_select_secondary(nova_vpn_slots.SECONDARY_PROFILE, profile_group=nova_profiles.GROUP_CUSTOM, profile_id=sec_pid)

    def _pointer_root(self):
        try:
            return self.canvas.winfo_pointerx(), self.canvas.winfo_pointery()
        except Exception:
            return 0, 0

    def _on_menu_click(self, x_root=None, y_root=None):
        if callable(self.on_menu):
            if x_root is None or y_root is None:
                x_root, y_root = self._pointer_root()
            self.on_menu(self.active_tab, x_root, y_root)

    def _on_server_pick_click(self, kind):
        x_root, y_root = self._pointer_root()
        if callable(self.on_pick_server):
            self.on_pick_server(self.active_tab, kind, x_root, y_root)
        else:
            self._on_menu_click(x_root, y_root)

    def _on_proton_port_click(self):
        if callable(self.on_proton_port_menu):
            x_root, y_root = self._pointer_root()
            self.on_proton_port_menu(self.active_tab, x_root, y_root)
        else:
            self._cycle_proton_port()

    def _on_next_click(self):
        if callable(self.on_next) and not self._busy.get(self.active_tab):
            self.on_next(self.active_tab)

    def _cycle_proton_port(self):
        base_ports = list(getattr(nova_proton, "PORTS", (51820, 443, 1194, 88, 5060, 1224, 80, 4569, 4500, 500, 123)) or (51820,))
        cycle = [None] + [p for p in base_ports if p is not None]
        if self.active_tab == "primary":
            cur = nova_vpn_slots.normalize_proton_port((self._state.get("primary_choice") or {}).get("port"))
            nxt = cycle[(cycle.index(cur) + 1) % len(cycle)] if cur in cycle else cycle[1]
            self._trigger_primary(kind=nova_vpn_slots.PRIMARY_PROTON, port=nxt)
        else:
            cur = nova_vpn_slots.normalize_proton_port((self._state.get("secondary_choice") or {}).get("port"))
            nxt = cycle[(cycle.index(cur) + 1) % len(cycle)] if cur in cycle else cycle[1]
            self._trigger_secondary(chip_key=nova_vpn_slots.PRIMARY_PROTON, port=nxt)

    def _on_proton_refresh_click(self):
        if callable(self.on_proton_refresh):
            self.on_proton_refresh()

    def _build_subrow_items(self):
        kind = self._active_sub_kind()
        if kind == nova_vpn_slots.PRIMARY_PROTON:
            choice = (self._state.get("primary_choice") if self.active_tab == "primary" else self._state.get("secondary_choice")) or {}
            selected_cc = str(choice.get("country") or "").upper()
            port = nova_vpn_slots.normalize_proton_port(choice.get("port"))
            countries = list(self._state.get("proton_countries") or ())
            shown_cc = []
            if selected_cc and selected_cc not in countries:
                shown_cc.append(selected_cc)
            for code in countries:
                if code and code not in shown_cc:
                    shown_cc.append(code)
            country_items = [
                {
                    "id": "proton_cc_auto",
                    "label": "Авто",
                    "selected": not selected_cc,
                    "command": (lambda: self._trigger_primary(kind=nova_vpn_slots.PRIMARY_PROTON, country="", profile=""))
                    if self.active_tab == "primary"
                    else (lambda: self._trigger_secondary(chip_key=nova_vpn_slots.PRIMARY_PROTON, country="", profile_id="")),
                }
            ]
            for code in shown_cc:
                country_items.append({
                    "id": f"proton_cc_{code}",
                    "label": code,
                    "selected": selected_cc == code,
                    "command": (lambda c=code: self._trigger_primary(kind=nova_vpn_slots.PRIMARY_PROTON, country=c, profile=""))
                    if self.active_tab == "primary"
                    else (lambda c=code: self._trigger_secondary(chip_key=nova_vpn_slots.PRIMARY_PROTON, country=c, profile_id="")),
                })
            action_items = [
                {
                    "id": "proton_servers",
                    "label": "Сервер ▾",
                    "selected": bool(choice.get("profile")),
                    "command": lambda: self._on_server_pick_click(nova_vpn_slots.PRIMARY_PROTON),
                },
                {
                    "id": "proton_port",
                    "label": ("Порт: Авто ▾" if port is None else f"Порт: {port} ▾"),
                    "selected": port is not None,
                    "command": self._on_proton_port_click,
                },
                {
                    "id": "proton_refresh",
                    "label": "↻",
                    "selected": False,
                    "command": self._on_proton_refresh_click,
                },
            ]
            return ("rows", [country_items, action_items])

        if kind == nova_vpn_slots.PRIMARY_OPERA:
            if self.active_tab == "primary":
                cur = nova_vpn_slots.normalize_opera_region((self._state.get("primary_choice") or {}).get("region") or "EU")
                return ("chips", [
                    {"id": f"opera_{reg}", "label": reg, "selected": cur == reg, "command": lambda r=reg: self._trigger_primary(kind=nova_vpn_slots.PRIMARY_OPERA, region=r)}
                    for reg in nova_vpn_slots.OPERA_REGIONS
                ])
            cur = nova_vpn_slots.normalize_opera_region((self._state.get("secondary_choice") or {}).get("opera_region") or "EU")
            return ("chips", [
                {"id": f"opera_{reg}", "label": reg, "selected": cur == reg, "command": lambda r=reg: self._trigger_secondary(chip_key=nova_vpn_slots.PRIMARY_OPERA, opera_region=r)}
                for reg in nova_vpn_slots.OPERA_REGIONS
            ])

        if kind == nova_vpn_slots.PRIMARY_TOR:
            cur = (
                (self._state.get("primary_choice") or {}).get("entry")
                if self.active_tab == "primary"
                else (self._state.get("secondary_choice") or {}).get("tor_entry")
            )
            cur = nova_vpn_slots.normalize_tor_entry(cur or "auto")
            compact_entries = (
                ("auto", "Авто"),
                ("direct", "Прямой"),
                ("snowflake", "Snowflake"),
                ("webtunnel", "WebTunnel"),
                ("obfs4", "obfs4"),
            )
            return ("chips", [
                {
                    "id": f"tor_{ek}",
                    "label": el,
                    "selected": cur == ek,
                    "command": (lambda e=ek: self._trigger_primary(kind=nova_vpn_slots.PRIMARY_TOR, entry=e))
                    if self.active_tab == "primary"
                    else (lambda e=ek: self._trigger_secondary(chip_key=nova_vpn_slots.PRIMARY_TOR, tor_entry=e)),
                }
                for ek, el in compact_entries
            ])

        if kind == nova_vpn_slots.PRIMARY_NOVA:
            choice = (self._state.get("primary_choice") if self.active_tab == "primary" else self._state.get("secondary_choice")) or {}
            count = int(self._state.get("nova_count") or 0)
            return ("chips", [
                {"id": "nova_servers", "label": f"Серверы ({count}) ▾", "selected": bool(choice.get("profile")), "command": lambda: self._on_server_pick_click(nova_vpn_slots.PRIMARY_NOVA)},
                {"id": "nova_scan", "label": "Пинг ↻", "selected": False, "command": lambda: self.on_nova_scan() if callable(self.on_nova_scan) else None},
            ])

        if kind == nova_vpn_slots.PRIMARY_CUSTOM:
            choice = (self._state.get("primary_choice") if self.active_tab == "primary" else self._state.get("secondary_choice")) or {}
            count = int(self._state.get("custom_count") or 0)
            return ("chips", [
                {"id": "custom_pick", "label": f"Выбрать ({count}) ▾", "selected": bool(choice.get("profile")), "command": lambda: self._on_server_pick_click(nova_vpn_slots.PRIMARY_CUSTOM)},
                {"id": "custom_profiles", "label": "Профили…", "selected": False, "command": lambda: self.on_open_profiles() if callable(self.on_open_profiles) else None},
            ])

        if kind == nova_vpn_slots.SECONDARY_OFF:
            return ("hint", "Дополнительный VPN отключён вручную")
        if self.active_tab == "secondary" and kind == nova_vpn_slots.SECONDARY_AUTO:
            sec_state = str(self._state.get("secondary_state") or "")
            if sec_state == "standby":
                return ("hint", "Ожидание: основной VPN зарубежный, маршруты Доп. не заданы")
            return ("hint", "Авто: Proton → Nova → Opera → Tor (включается при необходимости)")
        if kind == nova_vpn_slots.PRIMARY_AUTO:
            return ("hint", "Авто: Proton → Nova → WARP → MASQUE → Opera → Tor")
        if kind in (nova_vpn_slots.PRIMARY_CF_AWG, nova_vpn_slots.PRIMARY_CF_MASQUE):
            if self.active_tab == "primary":
                return ("hint", format_cf_selector_hint(kind, self._state))
            if kind == nova_vpn_slots.PRIMARY_CF_AWG:
                return ("hint", "Cloudflare AWG (AmneziaWG) · порт 1370")
            return ("hint", "Cloudflare MASQUE (HTTP/3) · порт 1370")
        return ("hint", "")

    def _register_hit(self, item_id, rect, radius, command, tooltip_plate=True, selected=False, hover_width=1.1, outline_color=None):
        self._hit_items.append({
            "id": item_id,
            "rect": rect,
            "radius": radius,
            "command": command,
            "plate": tooltip_plate,
            "selected": bool(selected),
            "hover_width": float(hover_width),
            "outline_color": outline_color,
        })

    def _pill_outline_photo(self, width, height, radius, color, thickness=1.5, alpha=215):
        w = max(4, int(round(width)))
        h = max(4, int(round(height)))
        r = max(1, min(int(round(radius)), w // 2, h // 2))
        t = max(1.0, float(thickness))
        a = max(0, min(255, int(alpha)))
        key = (w, h, r, str(color), round(t * 10), a)
        photo = self._outline_cache.get(key)
        if photo is not None:
            return photo
        rgb = _hex_to_rgb(color)
        rgba = None
        try:
            buf = nova_native.render_pill_ring(w, h, r, rgb, t, a)
            if buf is not None:
                rgba = Image.frombytes("RGBA", (w, h), buf)
        except Exception:
            rgba = None
        if rgba is None:
            k = 6 if w * h <= 40000 else 4
            outer = Image.new("L", (w * k, h * k), 0)
            ImageDraw.Draw(outer).rounded_rectangle(
                (0, 0, w * k - 1, h * k - 1), radius=r * k, fill=255
            )
            inset = round(t * k)
            inner = Image.new("L", (w * k, h * k), 0)
            if w * k - 1 - inset > inset and h * k - 1 - inset > inset:
                ImageDraw.Draw(inner).rounded_rectangle(
                    (inset, inset, w * k - 1 - inset, h * k - 1 - inset),
                    radius=max(0, r * k - inset), fill=255,
                )
            ring_mask = ImageChops.subtract(outer, inner).reduce(k)
            if a < 255:
                ring_mask = ring_mask.point(lambda v: v * a // 255)
            rgba = Image.new("RGBA", (w, h), rgb + (0,))
            rgba.putalpha(ring_mask)
        photo = ImageTk.PhotoImage(rgba, master=self.canvas)
        if len(self._outline_cache) >= 128:
            self._outline_cache.clear()
        self._outline_cache[key] = photo
        return photo

    def _hit_pill_photo(self, width, height, radius):
        """Invisible (alpha=1) pill PhotoImage so Tk delivers pointer enter/motion across the whole button."""
        w = max(4, int(round(width)))
        h = max(4, int(round(height)))
        r = max(1, min(int(round(radius)), w // 2, h // 2))
        key = (w, h, r)
        photo = self._hit_image_cache.get(key)
        if photo is not None:
            return photo
        rgba = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        ImageDraw.Draw(rgba).rounded_rectangle((0, 0, w - 1, h - 1), radius=r, fill=(0, 0, 0, 1))
        photo = ImageTk.PhotoImage(rgba, master=self.canvas)
        if len(self._hit_image_cache) >= 128:
            self._hit_image_cache.clear()
        self._hit_image_cache[key] = photo
        return photo

    def _draw_hit_area(self, rect, radius):
        x1, y1, x2, y2 = (round(v) for v in rect)
        w, h = x2 - x1, y2 - y1
        if w < 4 or h < 4:
            return None
        photo = self._hit_pill_photo(w, h, radius)
        self._draw_images.append(photo)
        return self.canvas.create_image(x1, y1, image=photo, anchor="nw", tags=(self.tag_prefix,))

    def _draw_pill_outline(self, rect, radius, color, width=1.5, alpha=215, extra_tag=None, store=None):
        x1, y1, x2, y2 = (round(v) for v in rect)
        w, h = x2 - x1, y2 - y1
        if w < 4 or h < 4:
            return None
        photo = self._pill_outline_photo(w, h, radius, color, thickness=width, alpha=alpha)
        (self._draw_images if store is None else store).append(photo)
        tags = (self.tag_prefix, extra_tag) if extra_tag else (self.tag_prefix,)
        return self.canvas.create_image(x1, y1, image=photo, anchor="nw", tags=tags)

    def _redraw(self):
        try:
            if not self.canvas.winfo_exists():
                return
        except tk.TclError:
            return

        self.canvas.delete(self.tag_prefix)
        self.canvas.delete(self.tag_prefix + "_hover")
        self._hit_items.clear()
        self._draw_images.clear()
        self._hover_images.clear()
        new_plates = set()

        left, top, right, bottom = self.rect
        width = max(260.0, right - left)
        scale = self.scale

        accent = str(self.theme.get("accent") or "#9ecbff")
        text_color = str(self.theme.get("text") or "#f0f4fa")
        value_color = str(self.theme.get("value") or "#b8c7dc")
        muted_color = str(self.theme.get("muted") or "#7f8da3")
        border_color = str(self.theme.get("border") or "#40526a")
        accent_rgb = _hex_to_rgb(accent)
        sel_tint = (*accent_rgb, 64)
        tab_tint = (*accent_rgb, 52)
        idle_tint = None

        tab_font = self._font("control", bold=True)
        tab_font_idle = self._font("control", bold=False)
        chip_font = self._font("caption", bold=True)
        chip_font_idle = self._font("caption", bold=False)
        sub_font = self._font("caption", bold=False)
        sub_font_sel = self._font("caption", bold=True)

        # Row 1: Primary | Secondary pill tabs + circular › and ⋯ utility buttons
        tab_h = round(24 * scale)
        tab_y1 = top
        tab_y2 = tab_y1 + tab_h
        tab_rad = tab_h / 2

        util_w = tab_h
        util_gap = round(6 * scale)
        menu_rect = (right - util_w, tab_y1, right, tab_y2)
        next_rect = (menu_rect[0] - util_gap - util_w, tab_y1, menu_rect[0] - util_gap, tab_y2)

        p_up = bool(self._state.get("primary_up"))
        p_lbl = str(self._state.get("primary_label") or "АВТО")
        s_state = str(self._state.get("secondary_state") or "standby")
        s_up = bool(self._state.get("secondary_up"))
        s_lbl = str(self._state.get("secondary_label") or "ВЫКЛ")

        p_dot = _COLOR_PRIMARY_UP if p_up else muted_color
        s_dot = (
            (_COLOR_TOR_UP if "TOR" in s_lbl.upper() else _COLOR_SECONDARY_UP) if s_up
            else _COLOR_STANDBY if s_state == "standby"
            else muted_color
        )

        avail_tabs_w = max(140.0, next_rect[0] - left - round(8 * scale))
        p_text = f"Основной · {p_lbl}"
        s_text = f"Доп. · {s_lbl}"
        p_req = self._measure(p_text, tab_font) + round(28 * scale)
        s_req = self._measure(s_text, tab_font) + round(28 * scale)
        if p_req + s_req + round(6 * scale) > avail_tabs_w:
            half = (avail_tabs_w - round(6 * scale)) / 2
            p_req = s_req = half

        tab_specs = (
            ("primary", left, left + p_req, p_text, p_dot),
            ("secondary", left + p_req + round(6 * scale), left + p_req + round(6 * scale) + s_req, s_text, s_dot),
        )
        for tkey, tx1, tx2, tlabel, tdot in tab_specs:
            is_sel = self.active_tab == tkey
            is_hot = self._hover_id == f"tab_{tkey}"
            trect = (tx1, tab_y1, tx2, tab_y2)
            plate_key = f"{self.tag_prefix}_tab_{tkey}"
            if self.scene is not None:
                self.scene.set_plate(plate_key, trect, tab_rad, tint=tab_tint if is_sel else idle_tint)
                new_plates.add(plate_key)
            if is_sel:
                self._draw_pill_outline(trect, tab_rad, accent, width=1.4 * scale, alpha=210)
            elif self.scene is None:
                self._draw_pill_outline(trect, tab_rad, border_color, width=1.0, alpha=150)
            self._draw_hit_area(trect, tab_rad)
            dot_r = round(3.2 * scale)
            dot_cx = tx1 + round(11 * scale)
            cy = (tab_y1 + tab_y2) / 2
            self.canvas.create_oval(dot_cx - dot_r, cy - dot_r, dot_cx + dot_r, cy + dot_r, fill=tdot, outline="", tags=(self.tag_prefix,))
            self.canvas.create_text(
                dot_cx + round(7 * scale), cy,
                text=tlabel, anchor="w",
                font=tab_font if is_sel else tab_font_idle,
                fill=text_color if is_sel else value_color,
                tags=(self.tag_prefix,),
            )
            self._register_hit(
                f"tab_{tkey}", trect, tab_rad, lambda k=tkey: self.set_tab(k),
                selected=is_sel, hover_width=1.1 * scale, outline_color=_mix_hex(border_color, accent, 0.6),
            )

        busy_now = bool(self._busy.get(self.active_tab))
        for uid, urect, ulabel, ucmd in (
            ("util_next", next_rect, "…" if busy_now else "›", self._on_next_click),
            ("util_menu", menu_rect, "⋯", self._on_menu_click),
        ):
            plate_key = f"{self.tag_prefix}_{uid}"
            if self.scene is not None:
                self.scene.set_plate(plate_key, urect, tab_rad, tint=idle_tint)
                new_plates.add(plate_key)
            self._draw_hit_area(urect, tab_rad)
            self.canvas.create_text(
                (urect[0] + urect[2]) / 2, (urect[1] + urect[3]) / 2,
                text=ulabel, anchor="center", font=tab_font,
                fill=muted_color if (uid == "util_next" and busy_now) else text_color,
                tags=(self.tag_prefix,),
            )
            self._register_hit(uid, urect, tab_rad, ucmd, selected=False, hover_width=1.1 * scale, outline_color=accent)

        # Row 2 & 3: 2x4 stadium-pill chip grid
        chips = nova_vpn_slots.PRIMARY_CHIPS if self.active_tab == "primary" else nova_vpn_slots.SECONDARY_CHIPS
        selected_chip = (
            (self._state.get("primary_choice") or {}).get("kind") or nova_vpn_slots.PRIMARY_AUTO
            if self.active_tab == "primary"
            else self._selected_secondary_chip()
        )
        if selected_chip == nova_vpn_slots.PRIMARY_VLESS:
            selected_chip = nova_vpn_slots.PRIMARY_CUSTOM

        grid_top = tab_y2 + round(6 * scale)
        col_gap = round(8 * scale)
        row_gap = round(5 * scale)
        chip_w = (width - col_gap * 3) / 4
        chip_h = round(26 * scale)
        chip_rad = chip_h / 2

        for idx, (ckey, clabel) in enumerate(chips[:8]):
            row = idx // 4
            col = idx % 4
            cx1 = left + col * (chip_w + col_gap)
            cy1 = grid_top + row * (chip_h + row_gap)
            crect = (cx1, cy1, cx1 + chip_w, cy1 + chip_h)
            is_sel = ckey == selected_chip
            plate_key = f"{self.tag_prefix}_chip_{idx}"
            if self.scene is not None:
                self.scene.set_plate(plate_key, crect, chip_rad, tint=sel_tint if is_sel else idle_tint)
                new_plates.add(plate_key)
            if is_sel:
                self._draw_pill_outline(crect, chip_rad, accent, width=1.5 * scale, alpha=220)
            elif self.scene is None:
                self._draw_pill_outline(crect, chip_rad, border_color, width=1.0, alpha=150)
            self._draw_hit_area(crect, chip_rad)
            label_color = accent if is_sel else text_color
            self.canvas.create_text(
                (crect[0] + crect[2]) / 2, (crect[1] + crect[3]) / 2,
                text=clabel, anchor="center",
                font=chip_font if is_sel else chip_font_idle,
                fill=label_color,
                tags=(self.tag_prefix,),
            )
            cmd = (
                (lambda k=ckey: self._trigger_primary(kind=k))
                if self.active_tab == "primary"
                else (lambda k=ckey: self._trigger_secondary(chip_key=k))
            )
            self._register_hit(
                f"chip_{idx}_{ckey}", crect, chip_rad, cmd,
                selected=is_sel, hover_width=1.1 * scale, outline_color=_mix_hex(border_color, accent, 0.6),
            )

        # Row 4 (+ optional Row 5 for Proton countries + actions): Contextual pill sub-row
        sub_y1 = grid_top + chip_h * 2 + row_gap + round(7 * scale)
        sub_kind, sub_payload = self._build_subrow_items()

        def _draw_sub_row(items, row_y1, row_h, plate_prefix, overflow_cmd=None):
            row_y2 = min(bottom, row_y1 + row_h)
            if row_y2 - row_y1 < 12:
                return
            row_rad = max(6.0, (row_y2 - row_y1) / 2)
            sx = left
            sgap = round(6 * scale)
            pad_x = round(14 * scale) if row_h <= round(23 * scale) else round(18 * scale)
            min_w = round(26 * scale) if row_h <= round(23 * scale) else round(28 * scale)
            more_label = "Ещё ▾"
            more_w = max(min_w, self._measure(more_label, sub_font) + pad_x)
            for sidx, item in enumerate(items):
                slabel = str(item["label"])
                sw = max(min_w, self._measure(slabel, sub_font_sel if item["selected"] else sub_font) + pad_x)
                remaining = len(items) - sidx - 1
                reserve = (sgap + more_w) if (overflow_cmd is not None and remaining > 0) else 0
                if sx + sw + reserve > right and sidx > 0:
                    if overflow_cmd is not None and sx + more_w <= right + 1:
                        mrect = (sx, row_y1, min(right, sx + more_w), row_y2)
                        plate_key = f"{self.tag_prefix}_{plate_prefix}_more"
                        if self.scene is not None:
                            self.scene.set_plate(plate_key, mrect, row_rad, tint=idle_tint)
                            new_plates.add(plate_key)
                        elif self.scene is None:
                            self._draw_pill_outline(mrect, row_rad, border_color, width=1.0, alpha=150)
                        self._draw_hit_area(mrect, row_rad)
                        self.canvas.create_text(
                            (mrect[0] + mrect[2]) / 2, (mrect[1] + mrect[3]) / 2,
                            text=more_label, anchor="center", font=sub_font, fill=value_color,
                            tags=(self.tag_prefix,),
                        )
                        self._register_hit(
                            f"sub_{plate_prefix}_more", mrect, row_rad, overflow_cmd,
                            selected=False, hover_width=1.0 * scale, outline_color=_mix_hex(border_color, accent, 0.6),
                        )
                    break
                srect = (sx, row_y1, min(right, sx + sw), row_y2)
                is_sel = bool(item["selected"])
                plate_key = f"{self.tag_prefix}_{plate_prefix}_{sidx}"
                if self.scene is not None:
                    self.scene.set_plate(plate_key, srect, row_rad, tint=sel_tint if is_sel else idle_tint)
                    new_plates.add(plate_key)
                if is_sel:
                    self._draw_pill_outline(srect, row_rad, accent, width=1.3 * scale, alpha=210)
                elif self.scene is None:
                    self._draw_pill_outline(srect, row_rad, border_color, width=1.0, alpha=150)
                self._draw_hit_area(srect, row_rad)
                self.canvas.create_text(
                    (srect[0] + srect[2]) / 2, (srect[1] + srect[3]) / 2,
                    text=slabel, anchor="center",
                    font=sub_font_sel if is_sel else sub_font,
                    fill=accent if is_sel else value_color,
                    tags=(self.tag_prefix,),
                )
                self._register_hit(
                    f"sub_{item['id']}", srect, row_rad, item["command"],
                    selected=is_sel, hover_width=1.0 * scale, outline_color=_mix_hex(border_color, accent, 0.6),
                )
                sx += sw + sgap

        if sub_kind == "hint":
            sub_h = round(24 * scale)
            sub_y2 = min(bottom, sub_y1 + sub_h)
            self.canvas.create_text(
                left + round(4 * scale), (sub_y1 + sub_y2) / 2,
                text=str(sub_payload), anchor="w", font=sub_font, fill=value_color,
                tags=(self.tag_prefix,),
            )
        elif sub_kind == "rows":
            sub_h = round(22 * scale)
            sub_row_gap = round(5 * scale)
            for ridx, ritems in enumerate(sub_payload):
                ry1 = sub_y1 + ridx * (sub_h + sub_row_gap)
                overflow = (lambda: self._on_server_pick_click(nova_vpn_slots.PRIMARY_PROTON)) if ridx == 0 else None
                _draw_sub_row(ritems, ry1, sub_h, f"sub_{ridx}", overflow_cmd=overflow)
        else:
            _draw_sub_row(sub_payload, sub_y1, round(24 * scale), "sub")

        if self.scene is not None:
            for stale in self._active_plates - new_plates:
                self.scene.remove_plate(stale)
        self._active_plates = new_plates
        self._update_hover_visual()

        self.canvas.tag_bind(self.tag_prefix, "<Enter>", self._handle_motion)
        self.canvas.tag_bind(self.tag_prefix, "<Motion>", self._handle_motion)
        self.canvas.tag_bind(self.tag_prefix, "<Leave>", self._handle_leave)
        self.canvas.tag_bind(self.tag_prefix, "<Button-1>", self._handle_click)

    def _update_hover_visual(self):
        hover_tag = self.tag_prefix + "_hover"
        try:
            self.canvas.delete(hover_tag)
        except tk.TclError:
            return
        self._hover_images.clear()
        if not self._hover_id or self._gpu_hot_handled:
            return
        for item in self._hit_items:
            if item["id"] == self._hover_id and not item["selected"] and item["outline_color"]:
                self._draw_pill_outline(
                    item["rect"],
                    item["radius"],
                    item["outline_color"],
                    width=item["hover_width"],
                    alpha=175,
                    extra_tag=hover_tag,
                    store=self._hover_images,
                )
                break

    def _hit_at(self, x, y):
        for item in self._hit_items:
            x1, y1, x2, y2 = item["rect"]
            if x1 <= x <= x2 and y1 <= y <= y2:
                return item
        return None

    def _handle_motion(self, event):
        hit = self._hit_at(event.x, event.y)
        new_id = hit["id"] if hit is not None else None
        if new_id == self._hover_id:
            return
        self._hover_id = new_id
        self._gpu_hot_handled = bool(
            self.scene is not None
            and (self.scene.set_hot(hit["rect"], hit["radius"]) if hit is not None else self.scene.set_hot(None, 0))
        )
        try:
            self.canvas.configure(cursor="hand2" if hit is not None else "")
        except tk.TclError:
            pass
        self._update_hover_visual()

    def _handle_leave(self, event=None):
        if event is not None and self._hit_at(event.x, event.y) is not None:
            self._handle_motion(event)
            return
        self._handle_canvas_leave()

    def _handle_canvas_leave(self, _event=None):
        had_hover = self._hover_id is not None or self._gpu_hot_handled
        self._hover_id = None
        if self.scene is not None:
            self.scene.set_hot(None, 0)
        self._gpu_hot_handled = False
        if not had_hover:
            return
        try:
            self.canvas.configure(cursor="")
        except tk.TclError:
            pass
        self._update_hover_visual()

    def _handle_click(self, event):
        hit = self._hit_at(event.x, event.y)
        if hit is not None and callable(hit.get("command")):
            hit["command"]()
            return "break"
        return None
