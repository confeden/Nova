use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::slots::{
    SECONDARY_OPERA, SECONDARY_TOR, ai_apps_auto_slots, browser_auto_slots,
    normalize_secondary_kind, primary_pac_tokens, route_chain, secondary_pac_tokens,
};

pub const AI_APP_PATH_MARKERS: &[&str] = &[
    "\\windowsapps\\claude_",
    "\\anthropicclaude\\",
    "\\claude\\claude-code\\",
    "\\.local\\bin\\claude.exe",
    "\\windowsapps\\openai.",
    "\\openai\\codex\\",
    "\\@openai\\codex\\",
    "\\opencode.exe",
    "\\@opencode-ai",
    "\\programs\\jan\\",
    "\\roaming\\jan\\data\\",
];

const APP_PROFILE_MARKERS: &[(&str, &[&str])] = &[
    ("Discord", &["discord"]),
    ("Telegram", &["telegram", "ayugram", "novagram", "tdesktop"]),
    ("WhatsApp", &["whatsapp", "whatsappdesktop"]),
    ("OBS", &["obs64.exe", "obs32.exe", "obs-studio"]),
    ("Spotify", &["\\spotify\\spotify.exe", "spotifyab.spotifymusic", "studio by spotify labs"]),
    ("AI Apps", AI_APP_PATH_MARKERS),
    ("Games", &["pathofexile", "path of exile", "poe"]),
];

pub fn match_app_by_process_path(process_path: &str) -> Option<&'static str> {
    let path_value = process_path.trim().to_lowercase();
    if path_value.is_empty() {
        return None;
    }
    let normalized = path_value.replace('/', "\\");
    let process_name = normalized.rsplit('\\').next().unwrap_or("");
    if process_name.starts_with("dns-ai") && process_name.ends_with(".exe") {
        return Some("DNS-AI");
    }
    if matches!(process_name, "pathofexilesteam.exe" | "pathofexile_x64steam.exe") {
        return Some("GamesDirect");
    }
    for (display_name, markers) in APP_PROFILE_MARKERS {
        if markers.iter().any(|m| !m.is_empty() && path_value.contains(m)) {
            return Some(display_name);
        }
    }
    None
}

pub fn name_in_domains(name: &str, domains: &[String]) -> bool {
    let host = name.trim().to_ascii_lowercase();
    let host = host.trim_start_matches('.');
    domains.iter().any(|raw| {
        let d = raw.trim().to_ascii_lowercase();
        let d = d.trim_start_matches('.');
        !d.is_empty() && (host == d || host.ends_with(&format!(".{d}")))
    })
}

pub fn drop_family_names(rules: &Map<String, Value>, family_domains: &[String]) -> Map<String, Value> {
    let mut out = Map::new();
    for (ns, srvs) in rules {
        if !name_in_domains(ns, family_domains) {
            out.insert(ns.clone(), srvs.clone());
        }
    }
    out
}

fn json_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

pub fn dns_ai_route_labels(primary_up: bool, secondary_up: bool, state: &Value) -> Vec<String> {
    let up = state.get("vpn_up").and_then(Value::as_object);
    let mut labels = Vec::new();
    for (label, available) in [("warp-socks", primary_up), ("opera-http", secondary_up)] {
        if available && up.is_none_or(|m| m.get(label).and_then(Value::as_bool).unwrap_or(false)) {
            labels.push(label.to_owned());
        }
    }
    let latency = state.get("latency_ms").and_then(Value::as_object);
    let rank = |label: &str| -> f64 {
        latency
            .and_then(|l| l.get(label))
            .and_then(|v| if v.is_boolean() { None } else { v.as_f64() })
            .filter(|&v| v.is_finite() && v >= 0.0)
            .unwrap_or(f64::INFINITY)
    };
    labels.sort_by(|a, b| rank(a).total_cmp(&rank(b)));
    let direct_failed = state
        .get("latency_errors")
        .and_then(Value::as_object)
        .and_then(|e| e.get("direct"))
        .is_some_and(json_truthy);
    if direct_failed {
        labels.push("direct".to_owned());
        labels
    } else {
        let mut out = vec!["direct".to_owned()];
        out.extend(labels);
        out
    }
}

pub fn canonical_routing_group(app_key: &str) -> &'static str {
    match app_key.trim().to_ascii_lowercase().as_str() {
        "browser" => "browser",
        "telegram" => "telegram",
        "whatsapp" => "whatsapp",
        "discord" => "discord",
        "games" | "poe" | "games-steam-direct" => "games",
        "obs" => "obs",
        "spotify" => "spotify",
        "ai_apps" | "claude" => "ai_apps",
        _ => "browser",
    }
}

pub fn normalize_route_mode(value: &str, default: &str) -> &'static str {
    let pick = |s: &str| -> Option<&'static str> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some("auto"),
            "warp" => Some("warp"),
            "opera" => Some("opera"),
            "direct" => Some("direct"),
            _ => None,
        }
    };
    pick(value).or_else(|| pick(default)).unwrap_or("auto")
}

pub fn browser_mode_from_legacy_pac(payload: &Value) -> &'static str {
    let Some(pac) = payload.get("pac").and_then(Value::as_object) else {
        return "auto";
    };
    let mode = pac.get("mode").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    let target = pac.get("full_target").and_then(Value::as_str).unwrap_or("");
    match mode.as_str() {
        "off" => "direct",
        "full" => normalize_route_mode(if target.is_empty() { "warp" } else { target }, "warp"),
        _ => "auto",
    }
}

pub fn pinned_egress_label(app_key: &str, settings: &Value) -> &'static str {
    let app = canonical_routing_group(app_key);
    if app != "telegram" {
        return "";
    }
    let mode = get_app_route_mode(app, settings);
    match mode {
        "warp" => "warp-socks",
        "opera" => "opera-http",
        _ => "",
    }
}

pub fn get_app_route_mode(app_key: &str, settings: &Value) -> &'static str {
    let key = canonical_routing_group(app_key);
    if let Some(routes) = settings.get("routes").and_then(Value::as_object) {
        if !routes.is_empty() {
            let mut mode = normalize_route_mode(routes.get(key).and_then(Value::as_str).unwrap_or(""), "auto");
            if key != "browser" && mode == "auto" {
                mode = normalize_route_mode(routes.get("browser").and_then(Value::as_str).unwrap_or(""), "auto");
            }
            return mode;
        }
    }
    if let Some(apps) = settings.get("apps").and_then(Value::as_object) {
        let mode = normalize_route_mode(apps.get(key).and_then(Value::as_str).unwrap_or(""), "auto");
        if key != "browser" && mode == "auto" {
            return browser_mode_from_legacy_pac(settings);
        }
        return mode;
    }
    browser_mode_from_legacy_pac(settings)
}

pub fn reorder_labels(mode: &str, default_labels: &[String]) -> Vec<String> {
    let labels: Vec<String> = default_labels
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let preferred: Vec<String> = match mode {
        "warp" => vec!["warp-socks".into(), "opera-http".into(), "direct".into()],
        "opera" => vec!["opera-http".into(), "warp-socks".into(), "direct".into()],
        "direct" => vec!["direct".into(), "warp-socks".into(), "opera-http".into()],
        _ => labels.clone(),
    };
    let mut out = Vec::new();
    for item in preferred.into_iter().chain(labels.iter().cloned()) {
        if labels.contains(&item) && !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

#[derive(Debug, Deserialize)]
pub struct PacRoutesReq {
    #[serde(default = "default_hybrid")]
    pub pac_mode: String,
    #[serde(default = "default_warp")]
    pub full_target: String,
    #[serde(default)]
    pub tor_pending: bool,
    pub primary_up: bool,
    #[serde(default)]
    pub primary_kind: String,
    #[serde(default)]
    pub primary_foreign: bool,
    #[serde(default)]
    pub primary_measured_foreign: bool,
    #[serde(default)]
    pub primary_country: String,
    pub secondary_up: bool,
    #[serde(default = "default_opera")]
    pub secondary_kind: String,
    #[serde(default)]
    pub secondary_foreign: bool,
    #[serde(default)]
    pub secondary_country: String,
    #[serde(default)]
    pub system_dns_ai: bool,
    #[serde(default)]
    pub dns_ai_active_for_routing: bool,
    #[serde(default)]
    pub killswitch: bool,
    #[serde(default = "default_1375")]
    pub tor_socks_port: u16,
    #[serde(default = "default_1378")]
    pub tor_http_port: u16,
    #[serde(default = "default_1372")]
    pub tgrelay_port: u16,
    #[serde(default)]
    pub tgrelay_open: bool,
    #[serde(default)]
    pub routes: BTreeMap<String, String>,
    #[serde(default)]
    pub eu_domains: Vec<String>,
    #[serde(default)]
    pub exclude_domains: Vec<String>,
    #[serde(default)]
    pub ai_list_domains: Vec<String>,
}

fn default_hybrid() -> String { "hybrid".into() }
fn default_warp() -> String { "warp".into() }
fn default_opera() -> String { SECONDARY_OPERA.into() }
fn default_1375() -> u16 { 1375 }
fn default_1378() -> u16 { 1378 }
fn default_1372() -> u16 { 1372 }

fn dedupe_route_chain(chain: &str) -> String {
    let mut seen = BTreeSet::new();
    let mut parts = Vec::new();
    for raw in chain.split(';') {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            parts.push(trimmed);
        }
    }
    parts.join("; ")
}

fn covered_by(host: &str, pool: &BTreeSet<String>) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    (0..parts.len()).any(|i| pool.contains(&parts[i..].join(".")))
}

pub fn compute_pac_routes(req: &PacRoutesReq) -> Value {
    let primary_route = primary_pac_tokens(&req.primary_kind, None, None).join("; ");
    let skind = normalize_secondary_kind(&req.secondary_kind);
    let secondary_route = secondary_pac_tokens(skind, None, None).join("; ");
    let secondary_up = req.secondary_up && !secondary_route.is_empty();
    let last_resort = if req.killswitch { "SOCKS5 127.0.0.1:1" } else { "DIRECT" };
    let closed_route = "SOCKS5 127.0.0.1:1";
    let ru_primary_blocked = !secondary_up && !req.primary_foreign && req.system_dns_ai;

    let route_for_target = |target: &str, strict: bool, allow_last_resort: bool| -> String {
        let t = target.trim().to_ascii_lowercase();
        if t == "direct" {
            return "DIRECT".to_owned();
        }
        if t == "warp" {
            let mut parts = Vec::new();
            if req.primary_up {
                parts.push(primary_route.as_str());
            } else if !strict && secondary_up {
                parts.push(secondary_route.as_str());
            }
            if parts.is_empty() {
                parts.push(if allow_last_resort { last_resort } else { closed_route });
            }
            return dedupe_route_chain(&parts.join("; "));
        }
        if t == "opera" {
            let mut parts = Vec::new();
            if secondary_up {
                parts.push(secondary_route.as_str());
            } else if !strict && req.primary_up && !ru_primary_blocked {
                parts.push(primary_route.as_str());
            }
            if parts.is_empty() {
                parts.push(if allow_last_resort { last_resort } else { closed_route });
            }
            return dedupe_route_chain(&parts.join("; "));
        }
        if t == "tor" {
            return format!(
                "SOCKS5 127.0.0.1:{}; PROXY 127.0.0.1:{}",
                req.tor_socks_port, req.tor_http_port
            );
        }
        "DIRECT".to_owned()
    };

    let mode_of = |key: &str| -> String {
        let browser = normalize_route_mode(req.routes.get("browser").map(String::as_str).unwrap_or(""), "auto");
        let val = req.routes.get(key).map(String::as_str).unwrap_or("");
        let m = normalize_route_mode(val, "auto");
        if key != "browser" && m == "auto" {
            browser.to_owned()
        } else {
            m.to_owned()
        }
    };

    let route_for_app_mode = |mode: &str, default_route: &str, pinned: bool| -> String {
        match mode.trim().to_ascii_lowercase().as_str() {
            "warp" => route_for_target("warp", pinned, !pinned),
            "opera" => route_for_target("opera", pinned, !pinned),
            "direct" => "DIRECT".to_owned(),
            _ => default_route.to_owned(),
        }
    };

    let browser_auto = req.pac_mode == "hybrid" && !req.tor_pending;
    let (ru_route, eu_route, telegram_web_route) = if browser_auto {
        let (main_slots, second_slots) = browser_auto_slots(
            req.primary_up,
            secondary_up,
            req.primary_measured_foreign,
            req.secondary_foreign,
        );
        let main_s: Vec<String> = main_slots.into_iter().map(str::to_owned).collect();
        let sec_s: Vec<String> = second_slots.into_iter().map(str::to_owned).collect();
        let tw_s = vec!["secondary".to_owned(), "primary".to_owned()];
        (
            route_chain(&main_s, req.primary_up, secondary_up, &primary_route, &secondary_route, closed_route),
            route_chain(&sec_s, req.primary_up, secondary_up, &primary_route, &secondary_route, closed_route),
            Some(route_chain(&tw_s, req.primary_up, secondary_up, &primary_route, &secondary_route, closed_route)),
        )
    } else {
        let eu_s: Vec<String> = if req.primary_foreign {
            vec!["primary".into(), "secondary".into()]
        } else {
            vec!["secondary".into()]
        };
        let ru_s: Vec<String> = vec!["primary".into(), "secondary".into()];
        (
            route_chain(&ru_s, req.primary_up, secondary_up, &primary_route, &secondary_route, last_resort),
            route_chain(&eu_s, req.primary_up, secondary_up, &primary_route, &secondary_route, last_resort),
            None,
        )
    };

    let main_class_route = if browser_auto && ru_route == closed_route {
        "DIRECT".to_owned()
    } else {
        ru_route.clone()
    };

    let tg_mode = mode_of("telegram");
    let mut telegram_route = route_for_app_mode(&tg_mode, &ru_route, true);
    if req.tgrelay_open && tg_mode == "auto" {
        telegram_route = format!(
            "SOCKS5 127.0.0.1:{0}; PROXY 127.0.0.1:{0}; {1}",
            req.tgrelay_port, telegram_route
        );
    }
    let discord_mode = mode_of("discord");
    let whatsapp_mode = mode_of("whatsapp");
    let spotify_mode = mode_of("spotify");
    let ai_apps_mode = mode_of("ai_apps");

    let discord_route = route_for_app_mode(&discord_mode, &ru_route, false);
    let whatsapp_route = route_for_app_mode(&whatsapp_mode, &ru_route, false);
    let spotify_route = route_for_app_mode(&spotify_mode, &eu_route, false);
    let ai_apps_route = if ai_apps_mode == "auto" {
        let slots: Vec<String> = ai_apps_auto_slots(
            req.primary_up,
            &req.primary_country,
            secondary_up,
            &req.secondary_country,
            skind,
        )
        .into_iter()
        .map(str::to_owned)
        .collect();
        let fallback = if req.dns_ai_active_for_routing { "DIRECT" } else { closed_route };
        route_chain(&slots, req.primary_up, secondary_up, &primary_route, &secondary_route, fallback)
    } else {
        route_for_app_mode(&ai_apps_mode, &eu_route, false)
    };

    let exclude_set: BTreeSet<String> = req.exclude_domains.iter().cloned().collect();
    let eu_over_exclude: Vec<String> = req
        .eu_domains
        .iter()
        .filter(|d| {
            !exclude_set.contains(*d) && {
                let parts: Vec<&str> = d.split('.').collect();
                (1..parts.len()).any(|i| exclude_set.contains(&parts[i..].join(".")))
            }
        })
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let ai_set: BTreeSet<String> = req.ai_list_domains.iter().cloned().collect();
    let second_set: BTreeSet<String> = req.eu_domains.iter().cloned().collect();
    let mut ai_second_set = BTreeSet::new();
    for d in &ai_set {
        if covered_by(d, &second_set) {
            ai_second_set.insert(d.clone());
        }
    }
    for d in &second_set {
        if covered_by(d, &ai_set) {
            ai_second_set.insert(d.clone());
        }
    }
    let ai_second_domains: Vec<String> = ai_second_set.into_iter().collect();

    let pac_full_route = route_for_target(&req.full_target, true, true);
    let pac_full_exclude = matches!(
        req.full_target.trim().to_ascii_lowercase().as_str(),
        "warp" | "opera"
    );

    json!({
        "browser_auto": browser_auto,
        "primary_route": primary_route,
        "secondary_route": secondary_route,
        "secondary_up": secondary_up,
        "secondary_is_tor": skind == SECONDARY_TOR,
        "secondary_is_profile": skind == crate::slots::SECONDARY_PROFILE,
        "ru_route": ru_route,
        "eu_route": eu_route,
        "main_class_route": main_class_route,
        "youtube_route": main_class_route,
        "telegram_web_route": telegram_web_route,
        "telegram_route": telegram_route,
        "discord_route": discord_route,
        "whatsapp_route": whatsapp_route,
        "spotify_route": spotify_route,
        "ai_apps_route": ai_apps_route,
        "pac_full_route": pac_full_route,
        "pac_full_exclude": pac_full_exclude,
        "eu_over_exclude": eu_over_exclude,
        "ai_second_domains": ai_second_domains,
        "ai_second_route": if browser_auto { eu_route } else if secondary_up { secondary_route } else { "DIRECT".to_owned() },
        "ai_unlock_guard_needed": !browser_auto && !(secondary_up || (req.primary_up && req.primary_foreign)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_matching_preserves_priority() {
        assert_eq!(match_app_by_process_path("C:\\Program Files\\DNS-AI\\dns-ai.exe"), Some("DNS-AI"));
        assert_eq!(match_app_by_process_path("C:\\Steam\\PathOfExileSteam.exe"), Some("GamesDirect"));
        assert_eq!(match_app_by_process_path("C:\\Users\\x\\AppData\\Local\\Discord\\app\\Discord.exe"), Some("Discord"));
        assert_eq!(match_app_by_process_path("C:\\Users\\x\\AppData\\Local\\AnthropicClaude\\claude.exe"), Some("AI Apps"));
        assert_eq!(match_app_by_process_path("C:\\Windows\\System32\\notepad.exe"), None);
    }

    #[test]
    fn pac_routes_respect_primary_opera_and_eu_over_exclude() {
        let req = PacRoutesReq {
            pac_mode: "hybrid".into(),
            full_target: "warp".into(),
            tor_pending: false,
            primary_up: true,
            primary_kind: "opera".into(),
            primary_foreign: true,
            primary_measured_foreign: true,
            primary_country: "NL".into(),
            secondary_up: false,
            secondary_kind: "off".into(),
            secondary_foreign: false,
            secondary_country: String::new(),
            system_dns_ai: false,
            dns_ai_active_for_routing: false,
            killswitch: false,
            tor_socks_port: 1375,
            tor_http_port: 1378,
            tgrelay_port: 1372,
            tgrelay_open: false,
            routes: BTreeMap::new(),
            eu_domains: vec!["store.steampowered.com".into(), "claude.ai".into()],
            exclude_domains: vec!["steampowered.com".into()],
            ai_list_domains: vec!["claude.ai".into()],
        };
        let res = compute_pac_routes(&req);
        assert_eq!(res["primary_route"], "PROXY 127.0.0.1:1371");
        assert_eq!(res["ru_route"], "PROXY 127.0.0.1:1371");
        assert_eq!(res["eu_route"], "PROXY 127.0.0.1:1371");
        assert_eq!(res["eu_over_exclude"], json!(["store.steampowered.com"]));
        assert_eq!(res["ai_second_domains"], json!(["claude.ai"]));
    }

    #[test]
    fn dns_ai_route_labels_moves_direct_behind_vpn_on_string_error() {
        let state = json!({
            "vpn_up": {"warp-socks": true, "opera-http": true},
            "latency_ms": {"warp-socks": 90, "opera-http": 25},
            "latency_errors": {"direct": "TLS до dns.dns-ai.ru: TimeoutError"},
        });
        assert_eq!(
            dns_ai_route_labels(true, true, &state),
            vec!["opera-http", "warp-socks", "direct"]
        );
        let empty_err = json!({
            "vpn_up": {"warp-socks": true, "opera-http": true},
            "latency_ms": {"warp-socks": 90, "opera-http": 25},
            "latency_errors": {"direct": ""},
        });
        assert_eq!(
            dns_ai_route_labels(true, true, &empty_err),
            vec!["direct", "opera-http", "warp-socks"]
        );
    }
}
