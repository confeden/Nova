from dataclasses import dataclass
from functools import lru_cache
import ipaddress
import json
import logging
from pathlib import Path
import time

import nova_dns_ai
import nova_native


@dataclass(frozen=True)
class AppRoutingProfile:
    key: str
    display_name: str
    process_names: tuple[str, ...]
    process_path_regex: str
    updater_path_regex: str | None = None
    ip_glob_patterns: tuple[str, ...] = ()
    domain_glob_patterns: tuple[str, ...] = ()
    path_markers: tuple[str, ...] = ()


SPOTIFY_DOMAINS = (
    "spotify.com", "spotify.net", "spotify.link", "spoti.fi", "byspotify.com",
    "scdn.co", "pscdn.co", "spotifycdn.com", "spotifycdn.net",
    "audio-ak-spotify-com.akamaized.net", "audio4-ak-spotify-com.akamaized.net",
    "heads4-ak-spotify-com.akamaized.net",
)

AI_APP_DOMAINS = (
    "claude.ai", "claude.com", "claude.site", "clau.de", "claudeusercontent.com", "anthropic.com",
    "chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com",
    "opencode.ai",
    "jan.ai", "huggingface.co", "hf.co",
)

AI_APP_PATH_MARKERS = (
    "\\windowsapps\\claude_", "\\anthropicclaude\\", "\\claude\\claude-code\\",
    "\\.local\\bin\\claude.exe",
    "\\windowsapps\\openai.", "\\openai\\codex\\", "\\@openai\\codex\\",
    "\\opencode.exe", "\\@opencode-ai",
    "\\programs\\jan\\", "\\roaming\\jan\\data\\",
)

VPN_ROUTE_MODES = ("warp", "opera")


@lru_cache(maxsize=1)
def get_default_app_routing_profiles():
    return {
        "discord": AppRoutingProfile(
            key="discord",
            display_name="Discord",
            process_names=(
                "Discord.exe", "Discord", "discord.exe", "discord",
                "DiscordCanary.exe", "DiscordCanary", "discordcanary.exe", "discordcanary",
                "DiscordPTB.exe", "DiscordPTB", "discordptb.exe", "discordptb",
            ),
            process_path_regex=r"(?i).*[\\/](discord|discordcanary|discordptb)[\\/].*",
            updater_path_regex=r"(?i).*[\\/](discord|discordcanary|discordptb)[\\/]update\.exe$",
            ip_glob_patterns=("discord*.txt",),
            domain_glob_patterns=("discord*.txt",),
            path_markers=("discord",),
        ),
        "telegram": AppRoutingProfile(
            key="telegram",
            display_name="Telegram",
            process_names=(
                "Telegram.exe", "Telegram", "telegram.exe", "telegram",
                "AyuGram.exe", "AyuGram", "ayugram.exe", "ayugram",
                "NovaGram.exe", "NovaGram", "novagram.exe", "novagram",
                "telegram desktop.exe", "telegram desktop",
            ),
            process_path_regex=r"(?i).*[\\/](telegram|ayugram|novagram|telegram desktop)[\\/].*",
            updater_path_regex=r"(?i).*[\\/](telegram|ayugram|novagram|telegram desktop)[\\/]updater\.exe$",
            ip_glob_patterns=("telegram*.txt", "ip_telegram*.txt"),
            domain_glob_patterns=("telegram*.txt",),
            path_markers=("telegram", "ayugram", "novagram", "tdesktop"),
        ),
        "whatsapp": AppRoutingProfile(
            key="whatsapp",
            display_name="WhatsApp",
            process_names=(
                "WhatsApp.exe", "WhatsApp", "whatsapp.exe", "whatsapp",
                "WhatsApp.Root.exe", "WhatsApp.Root", "whatsapp.root.exe", "whatsapp.root",
            ),
            process_path_regex=r"(?i).*(whatsappdesktop|whatsapp(?:\.root)?(?:\.exe)?).*",
            ip_glob_patterns=("whatsapp*.txt",),
            domain_glob_patterns=("whatsapp*.txt",),
            path_markers=("whatsapp", "whatsappdesktop"),
        ),
        "obs": AppRoutingProfile(
            key="obs",
            display_name="OBS",
            process_names=("obs64.exe", "obs32.exe", "OBS Studio.exe"),
            process_path_regex=r"(?i).*[\\/](obs64|obs32|obs-studio)[\\/].*",
            path_markers=("obs64.exe", "obs32.exe", "obs-studio"),
        ),
        "spotify": AppRoutingProfile(
            key="spotify",
            display_name="Spotify",
            process_names=("Spotify.exe", "spotify.exe", "Studio by Spotify Labs.exe"),
            process_path_regex=r"(?i).*([\\/]spotify[\\/]spotify\.exe|spotifyab\.spotifymusic|studio by spotify labs).*",
            path_markers=("\\spotify\\spotify.exe", "spotifyab.spotifymusic", "studio by spotify labs"),
        ),
        "ai_apps": AppRoutingProfile(
            key="ai_apps",
            display_name="AI Apps",
            process_names=(
                "Claude.exe", "claude.exe", "cowork-svc.exe", "ChatGPT.exe", "Codex.exe",
                "codex.exe", "OpenCode.exe", "opencode.exe", "Jan-Desktop.exe",
            ),
            process_path_regex=(
                r"(?i).*(\\windowsapps\\(claude_|openai\.)|\\anthropicclaude\\|\\claude\\claude-code\\"
                r"|\\\.local\\bin\\claude\.exe|\\@?openai\\codex\\|\\opencode\.exe|\\@opencode-ai"
                r"|\\programs\\jan\\|\\roaming\\jan\\data\\).*"
            ),
            path_markers=AI_APP_PATH_MARKERS,
        ),
        "games": AppRoutingProfile(
            key="games",
            display_name="Games",
            process_names=(
                "PathOfExile.exe", "pathofexile.exe",
                "PathOfExile_x64.exe", "pathofexile_x64.exe",
                "PathOfExile_KG.exe", "pathofexile_kg.exe",
                "PathOfExile_x64_KG.exe", "pathofexile_x64_kg.exe",
                "Client.exe", "client.exe",
            ),
            process_path_regex=r"(?i).*(path[- ]?of[- ]?exile|poe).*(?:\.exe)?$",
            path_markers=("pathofexile", "path of exile", "poe"),
        ),
    }


def match_app_by_process_path(process_path):
    return nova_native.call("match_app_by_process_path", {"path": str(process_path or "")})


_dns_ai_cache = {"checked": 0.0, "state": {}}


def dns_ai_route_state():
    now = time.monotonic()
    if now - _dns_ai_cache["checked"] >= 1.0:
        root = Path(__file__).resolve().parent
        if root.name.lower() == "resources":
            root = root.parent
        try:
            state = json.loads((root / "temp" / "dns-ai-route.json").read_text(encoding="utf-8-sig"))
            if not isinstance(state, dict):
                raise ValueError("DNS-AI routing state must be an object")
            if not isinstance(state.get("servers", []), list):
                raise ValueError("DNS-AI routing servers must be a list")
        except FileNotFoundError:
            state = {}
        except (OSError, ValueError) as error:
            logging.getLogger(__name__).warning("Cannot read DNS-AI routing state: %s", error)
            state = {}
        _dns_ai_cache.update(checked=now, state=state)
    state = _dns_ai_cache["state"]
    updated = state.get("updated")
    if (not state.get("active") or not isinstance(updated, (int, float))
            or not 0 <= time.time() - updated <= 30):
        return {}
    return state


def is_dns_ai_endpoint(host, port):
    if int(port) not in (53, 443, 853):
        return False
    state = dns_ai_route_state()
    if not state:
        return False
    try:
        address = ipaddress.ip_address(host)
        return any(address == ipaddress.ip_address(server) for server in state.get("servers", ()))
    except ValueError:
        return nova_dns_ai.is_dns_ai_name(host)


def dns_ai_route_labels(primary_up, secondary_up, state=None):
    state = dns_ai_route_state() if state is None else state
    return list(nova_native.call("dns_ai_route_labels", {
        "primary_up": bool(primary_up),
        "secondary_up": bool(secondary_up),
        "state": state if isinstance(state, dict) else {},
    }))


def name_in_domains(name, domains):
    return bool(nova_native.call("name_in_domains", {
        "name": str(name or ""),
        "domains": [str(d or "") for d in (domains or ())],
    }))


def drop_family_names(rules, family_domains):
    return dict(nova_native.call("drop_family_names", {
        "rules": dict(rules or {}),
        "domains": [str(d or "") for d in (family_domains or ())],
    }))
