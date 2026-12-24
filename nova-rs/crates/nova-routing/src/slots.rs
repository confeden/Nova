use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const HOME_COUNTRY: &str = "RU";
pub const AI_BLOCKED_COUNTRIES: &[&str] = &["RU", "BY"];
pub const PREFERRED_COUNTRIES: &[&str] = &["NL", "NO", "PL", "RO", "CA", "MX", "US", "SG", "JP", "CH"];

const EUROPE: &[&str] = &[
    "AL", "AD", "AT", "BA", "BE", "BG", "BY", "CH", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR",
    "GB", "GR", "HR", "HU", "IE", "IS", "IT", "LI", "LT", "LU", "LV", "MC", "MD", "ME", "MK", "MT",
    "NL", "NO", "PL", "PT", "RO", "RS", "RU", "SE", "SI", "SK", "SM", "UA", "VA",
];
const AMERICA: &[&str] = &[
    "AR", "BO", "BR", "CA", "CL", "CO", "CR", "CU", "DO", "EC", "GT", "HN", "JM", "MX", "NI", "PA",
    "PE", "PR", "PY", "SV", "US", "UY", "VE",
];
const ASIA: &[&str] = &[
    "AE", "AM", "AZ", "BD", "BH", "BN", "CN", "GE", "HK", "ID", "IL", "IN", "IQ", "IR", "JO", "JP",
    "KG", "KH", "KP", "KR", "KW", "KZ", "LA", "LB", "LK", "MM", "MN", "MO", "MY", "NP", "OM", "PH",
    "PK", "QA", "SA", "SG", "SY", "TH", "TJ", "TM", "TR", "TW", "UZ", "VN", "YE",
];
const NOT_COUNTRIES: &[&str] = &["EU", "XX", "ZZ", "AP"];

pub const PRIMARY_AUTO: &str = "auto";
pub const PRIMARY_PROTON: &str = "proton";
pub const PRIMARY_NOVA: &str = "nova";
pub const PRIMARY_CF_AWG: &str = "cf_awg";
pub const PRIMARY_CF_MASQUE: &str = "cf_masque";
pub const PRIMARY_OPERA: &str = "opera";
pub const PRIMARY_TOR: &str = "tor";
pub const PRIMARY_CUSTOM: &str = "custom";
pub const PRIMARY_VLESS: &str = "vless";
pub const PRIMARY_CF_WARP: &str = "cf_warp";
pub const NOVA_LIST_SUBSCRIPTION: &str = "nova-list";

pub const GROUP_CLOUDFLARE: &str = "AWG Cloudflare";
pub const GROUP_PROTON: &str = "AWG Proton";
pub const GROUP_MASQUE: &str = "MASQUE";
pub const GROUP_VLESS: &str = "VLESS";
pub const GROUP_CUSTOM: &str = "Custom";

pub const SECONDARY_OFF: &str = "off";
pub const SECONDARY_AUTO: &str = "auto";
pub const SECONDARY_OPERA: &str = "opera";
pub const SECONDARY_TOR: &str = "tor";
pub const SECONDARY_PROFILE: &str = "profile";

pub const RING_NOVA: &str = "Nova";
pub const RING_CUSTOM_OWN: &str = "Custom~own";

pub const AUTO_MODE_BUDGET_SEC: f64 = 120.0;
pub const EGRESS_FOREIGN_TRUST_SEC: f64 = 15.0 * 60.0;

pub const PAC_SERVER_PORT: u16 = 1369;
pub const PRIMARY_SOCKS_PORT: u16 = 1370;
pub const OPERA_HTTP_PORT: u16 = 1371;
pub const RELAY_PORT: u16 = 1372;
pub const SECONDARY_PROFILE_HTTP_PORT: u16 = 1373;
pub const TLS_TERMINATOR_PORT: u16 = 1374;
pub const TOR_SOCKS_PORT: u16 = 1375;
pub const UNLISTED_PROXY_PORT: u16 = 1376;
pub const PLANNED_WHATSAPP_RELAY_PORT: u16 = 1377;
pub const TOR_HTTP_PORT: u16 = 1378;
pub const SECONDARY_PROFILE_SOCKS_PORT: u16 = 1379;

pub const OPERA_REGIONS: &[&str] = &["EU", "US", "AS"];
pub const TOR_AUTO_ATTEMPTS: &[&str] = &["webtunnel", "obfs4", "snowflake", "vanilla"];
pub const TOR_ENTRY_KEYS: &[&str] = &["auto", "webtunnel", "obfs4", "snowflake", "vanilla", "direct"];

pub const PRIMARY_CHIPS: &[(&str, &str)] = &[
    ("auto", "АВТО"),
    ("proton", "PROTON"),
    ("nova", "NOVA"),
    ("cf_awg", "WARP"),
    ("cf_masque", "MASQUE"),
    ("opera", "OPERA"),
    ("tor", "TOR"),
    ("custom", "CUSTOM"),
];

pub const SECONDARY_CHIPS: &[(&str, &str)] = &[
    ("off", "ВЫКЛ"),
    ("auto", "АВТО"),
    ("proton", "PROTON"),
    ("nova", "NOVA"),
    ("cf_awg", "WARP"),
    ("opera", "OPERA"),
    ("tor", "TOR"),
    ("custom", "CUSTOM"),
];

pub fn normalize_country(value: &str) -> String {
    let text = value.trim().to_ascii_uppercase();
    let bytes = text.as_bytes();
    if bytes.len() == 2
        && bytes[0].is_ascii_uppercase()
        && bytes[1].is_ascii_uppercase()
        && !NOT_COUNTRIES.contains(&text.as_str())
    {
        text
    } else {
        String::new()
    }
}

pub fn is_foreign_country(value: &str) -> bool {
    let cc = normalize_country(value);
    !cc.is_empty() && cc != HOME_COUNTRY
}

pub fn is_ai_safe_country(value: &str) -> bool {
    let cc = normalize_country(value);
    !cc.is_empty() && !AI_BLOCKED_COUNTRIES.contains(&cc.as_str())
}

pub fn order_countries(codes: &[String]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for raw in codes {
        let code = normalize_country(raw);
        if !code.is_empty() && !seen.contains(&code) {
            seen.push(code);
        }
    }
    let mut preferred: Vec<String> = PREFERRED_COUNTRIES
        .iter()
        .filter(|c| seen.iter().any(|s| s == *c))
        .map(|c| (*c).to_owned())
        .collect();
    let mut europe = Vec::new();
    let mut america = Vec::new();
    let mut asia = Vec::new();
    let mut other = Vec::new();
    for code in seen {
        if PREFERRED_COUNTRIES.contains(&code.as_str()) {
            continue;
        }
        if EUROPE.contains(&code.as_str()) {
            europe.push(code);
        } else if AMERICA.contains(&code.as_str()) {
            america.push(code);
        } else if ASIA.contains(&code.as_str()) {
            asia.push(code);
        } else {
            other.push(code);
        }
    }
    europe.sort();
    america.sort();
    asia.sort();
    other.sort();
    preferred.extend(europe);
    preferred.extend(america);
    preferred.extend(asia);
    preferred.extend(other);
    preferred
}

pub fn primary_kind_of_group(group: &str) -> &'static str {
    match group.trim().to_ascii_lowercase().as_str() {
        "awg cloudflare" => PRIMARY_CF_AWG,
        "masque" => PRIMARY_CF_MASQUE,
        "awg proton" => PRIMARY_PROTON,
        "vless" => PRIMARY_VLESS,
        "custom" => PRIMARY_CUSTOM,
        _ => "",
    }
}

pub fn group_of_primary(kind: &str) -> Option<&'static str> {
    match kind.trim().to_ascii_lowercase().as_str() {
        PRIMARY_CF_AWG => Some(GROUP_CLOUDFLARE),
        PRIMARY_CF_MASQUE => Some(GROUP_MASQUE),
        PRIMARY_PROTON => Some(GROUP_PROTON),
        PRIMARY_VLESS => Some(GROUP_VLESS),
        PRIMARY_CUSTOM => Some(GROUP_CUSTOM),
        _ => None,
    }
}

pub fn proton_country_of(name: &str) -> String {
    let tail = name.trim().rsplit('/').next().unwrap_or("");
    if let Some((prefix, rest)) = tail.split_once("-FREE-") {
        if prefix.len() == 2
            && prefix.bytes().all(|b| b.is_ascii_alphabetic())
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return normalize_country(prefix);
        }
        return String::new();
    }
    if let Some((prefix, rest)) = tail.split_once('-') {
        if prefix.len() == 2
            && prefix.bytes().all(|b| b.is_ascii_alphabetic())
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return normalize_country(prefix);
        }
    }
    String::new()
}

pub fn normalize_proton_port(value: &Value) -> Option<u16> {
    match value {
        Value::Number(n) if !n.is_f64() || n.as_u64().is_some() => {
            n.as_u64().and_then(|v| if (1..=65535).contains(&v) { Some(v as u16) } else { None })
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed.len() <= 5 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                trimmed.parse::<u16>().ok().filter(|&p| p >= 1)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn normalize_opera_region(value: &str, default: &str) -> String {
    let mut text = value.trim().to_ascii_uppercase();
    if text == "AM" {
        text = "US".to_owned();
    }
    if OPERA_REGIONS.contains(&text.as_str()) {
        return text;
    }
    let fallback = default.trim().to_ascii_uppercase();
    if OPERA_REGIONS.contains(&fallback.as_str()) {
        fallback
    } else {
        "EU".to_owned()
    }
}

pub fn normalize_tor_entry(value: &str) -> String {
    let text = value.trim().to_ascii_lowercase();
    if TOR_ENTRY_KEYS.contains(&text.as_str()) {
        text
    } else {
        "auto".to_owned()
    }
}

pub fn normalize_secondary_mode(value: &str) -> &'static str {
    match value.trim().to_ascii_lowercase().as_str() {
        SECONDARY_OFF => SECONDARY_OFF,
        SECONDARY_OPERA => SECONDARY_OPERA,
        SECONDARY_TOR => SECONDARY_TOR,
        SECONDARY_PROFILE => SECONDARY_PROFILE,
        _ => SECONDARY_AUTO,
    }
}

pub fn normalize_secondary_kind(value: &str) -> &'static str {
    match value.trim().to_ascii_lowercase().as_str() {
        SECONDARY_OFF => SECONDARY_OFF,
        SECONDARY_TOR => SECONDARY_TOR,
        SECONDARY_PROFILE => SECONDARY_PROFILE,
        _ => SECONDARY_OPERA,
    }
}

pub fn primary_choice_from_selection(sel: &Value) -> Value {
    let empty = json!({"kind": PRIMARY_AUTO, "country": "", "profile": ""});
    let Some(obj) = sel.as_object() else {
        return empty;
    };
    let mode = obj.get("mode").and_then(Value::as_str).unwrap_or("").trim().to_ascii_lowercase();
    if mode == "opera" {
        let region = normalize_opera_region(
            obj.get("region").and_then(Value::as_str).unwrap_or(""),
            "EU",
        );
        return json!({"kind": PRIMARY_OPERA, "country": "", "profile": "", "opera_region": region});
    }
    if mode == "tor" {
        let entry = normalize_tor_entry(obj.get("entry").and_then(Value::as_str).unwrap_or(""));
        return json!({"kind": PRIMARY_TOR, "country": "", "profile": "", "tor_entry": entry});
    }
    if mode == "group" {
        let group = obj.get("group").and_then(Value::as_str).unwrap_or("");
        let kind = primary_kind_of_group(group);
        let sub = obj
            .get("subscription")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if (kind == PRIMARY_CUSTOM || kind == PRIMARY_VLESS) && sub == NOVA_LIST_SUBSCRIPTION {
            return json!({"kind": PRIMARY_NOVA, "country": "", "profile": ""});
        }
        if kind.is_empty() {
            return empty;
        }
        let country = if kind == PRIMARY_PROTON {
            normalize_country(obj.get("country").and_then(Value::as_str).unwrap_or(""))
        } else {
            String::new()
        };
        let mut out = json!({"kind": kind, "country": country, "profile": ""});
        if kind == PRIMARY_PROTON {
            if let Some(port) = obj.get("port").and_then(normalize_proton_port) {
                out["port"] = json!(port);
            }
        }
        return out;
    }
    if mode == "profile" {
        let profile = obj
            .get("profile")
            .or_else(|| obj.get("profile_id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let Some((group, name)) = profile.split_once('/') else {
            return empty;
        };
        let kind = primary_kind_of_group(group);
        if kind.is_empty() {
            return empty;
        }
        let sub = obj
            .get("subscription")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if (kind == PRIMARY_CUSTOM || kind == PRIMARY_VLESS) && sub == NOVA_LIST_SUBSCRIPTION {
            return json!({"kind": PRIMARY_NOVA, "country": "", "profile": profile});
        }
        let country = if kind == PRIMARY_PROTON {
            proton_country_of(name)
        } else {
            String::new()
        };
        let mut out = json!({"kind": kind, "country": country, "profile": profile});
        if kind == PRIMARY_PROTON {
            if let Some(port) = obj.get("port").and_then(normalize_proton_port) {
                out["port"] = json!(port);
            }
        }
        return out;
    }
    empty
}

pub fn selection_for_primary(
    kind: &str,
    country: &str,
    profile: &str,
    port: Option<&Value>,
    region: &str,
    entry: &str,
) -> Value {
    let kind_low = kind.trim().to_ascii_lowercase();
    if kind_low == PRIMARY_NOVA {
        let pid = profile.trim();
        if let Some((prefix, _)) = pid.split_once('/') {
            let p_low = prefix.trim().to_ascii_lowercase();
            if p_low == GROUP_CUSTOM.to_ascii_lowercase() || p_low == GROUP_VLESS.to_ascii_lowercase() {
                return json!({
                    "version": 1,
                    "mode": "profile",
                    "group": GROUP_CUSTOM,
                    "profile": pid,
                    "subscription": NOVA_LIST_SUBSCRIPTION,
                });
            }
        }
        return json!({
            "version": 1,
            "mode": "group",
            "group": GROUP_CUSTOM,
            "subscription": NOVA_LIST_SUBSCRIPTION,
        });
    }
    if kind_low == PRIMARY_OPERA {
        return json!({
            "version": 1,
            "mode": "opera",
            "region": normalize_opera_region(region, "EU"),
        });
    }
    if kind_low == PRIMARY_TOR {
        return json!({
            "version": 1,
            "mode": "tor",
            "entry": normalize_tor_entry(entry),
        });
    }
    let Some(group) = group_of_primary(&kind_low) else {
        return json!({"version": 1, "mode": "auto"});
    };
    let proton_port = if kind_low == PRIMARY_PROTON {
        port.and_then(normalize_proton_port)
    } else {
        None
    };
    let pid = profile.trim();
    if !pid.is_empty() {
        if let Some((prefix, _)) = pid.split_once('/') {
            let p_low = prefix.trim().to_ascii_lowercase();
            if p_low == group.to_ascii_lowercase()
                || (kind_low == PRIMARY_CUSTOM && p_low == GROUP_VLESS.to_ascii_lowercase())
            {
                let mut out = json!({"version": 1, "mode": "profile", "group": group, "profile": pid});
                if let Some(p) = proton_port {
                    out["port"] = json!(p);
                }
                return out;
            }
        }
    }
    let mut out = json!({"version": 1, "mode": "group", "group": group});
    if kind_low == PRIMARY_PROTON {
        let code = normalize_country(country);
        if !code.is_empty() {
            out["country"] = json!(code);
        }
        if let Some(p) = proton_port {
            out["port"] = json!(p);
        }
    }
    out
}

pub fn primary_indicator_label(
    backend: &str,
    profile_id: &str,
    connected: bool,
    choice_kind: &str,
    protocol: &str,
    region: &str,
) -> String {
    let b = backend.trim().to_ascii_lowercase();
    let ck = choice_kind.trim().to_ascii_lowercase();
    if connected {
        if b == "opera" {
            let reg = normalize_opera_region(region, "EU");
            return format!("OPERA {reg}");
        }
        if b == "tor" {
            return "TOR".to_owned();
        }
        if b == "masque" {
            if let Some((grp, _)) = profile_id.split_once('/') {
                if grp.eq_ignore_ascii_case(GROUP_CUSTOM) {
                    return "MASQUE".to_owned();
                }
            }
            return "CF MASQUE".to_owned();
        }
        if b == "vless" || b == "nova-list" {
            if b == "nova-list" || ck == PRIMARY_NOVA {
                return "NOVA".to_owned();
            }
            let proto = protocol.trim();
            return if proto.is_empty() {
                "VLESS".to_owned()
            } else {
                proto.to_ascii_uppercase()
            };
        }
        if b == "awg" {
            let (grp, name) = profile_id.split_once('/').unwrap_or(("", ""));
            let kind = if grp.is_empty() {
                PRIMARY_CF_AWG
            } else {
                primary_kind_of_group(grp)
            };
            if kind == PRIMARY_PROTON {
                let cc = proton_country_of(name);
                return if cc.is_empty() {
                    "PROTON".to_owned()
                } else {
                    format!("PROTON {cc}")
                };
            }
            if kind == PRIMARY_CUSTOM {
                return "AWG".to_owned();
            }
            return match kind {
                PRIMARY_CF_MASQUE => "CF MASQUE",
                PRIMARY_PROTON => "PROTON",
                PRIMARY_CUSTOM | PRIMARY_VLESS => "CUSTOM",
                _ => "CF AWG",
            }
            .to_owned();
        }
        if b == "cloudflare" || b == "warp-cli" {
            return "CF WARP".to_owned();
        }
    }
    match ck.as_str() {
        PRIMARY_NOVA => "NOVA",
        PRIMARY_PROTON => "PROTON",
        PRIMARY_CF_AWG => "CF AWG",
        PRIMARY_CF_MASQUE => "CF MASQUE",
        PRIMARY_OPERA => "OPERA",
        PRIMARY_TOR => "TOR",
        PRIMARY_CUSTOM | PRIMARY_VLESS => "CUSTOM",
        PRIMARY_CF_WARP => "CF WARP",
        _ => "АВТО",
    }
    .to_owned()
}

pub fn primary_ports(kind_or_backend: &str) -> (u16, u16) {
    match kind_or_backend.trim().to_ascii_lowercase().as_str() {
        "opera" => (0, OPERA_HTTP_PORT),
        "tor" => (TOR_SOCKS_PORT, TOR_HTTP_PORT),
        _ => (PRIMARY_SOCKS_PORT, 0),
    }
}

pub fn primary_pac_tokens(kind_or_backend: &str, http_port: Option<u16>, socks_port: Option<u16>) -> Vec<String> {
    match kind_or_backend.trim().to_ascii_lowercase().as_str() {
        "opera" => vec![format!("PROXY 127.0.0.1:{}", http_port.unwrap_or(OPERA_HTTP_PORT))],
        "tor" => vec![
            format!("SOCKS5 127.0.0.1:{}", socks_port.unwrap_or(TOR_SOCKS_PORT)),
            format!("PROXY 127.0.0.1:{}", http_port.unwrap_or(TOR_HTTP_PORT)),
        ],
        _ => vec![format!("SOCKS5 127.0.0.1:{}", socks_port.unwrap_or(PRIMARY_SOCKS_PORT))],
    }
}

pub fn primary_attempt(state: &Value, timeout: f64, first_byte_timeout: f64) -> Value {
    let primary = state.get("primary").and_then(Value::as_object);
    let kind = primary
        .and_then(|p| p.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let (socks, http) = primary_ports(&kind);
    let port = primary
        .and_then(|p| {
            let key = if kind == "opera" { "http_port" } else { "socks_port" };
            p.get(key).and_then(Value::as_u64)
        })
        .filter(|&p| p > 0 && p <= 65535)
        .map(|p| p as u16)
        .unwrap_or(if kind == "opera" { http } else { socks });
    if kind == "opera" {
        return json!({
            "kind": "http",
            "host": "127.0.0.1",
            "port": port,
            "label": "warp-socks",
            "egress": "opera",
            "timeout": timeout.max(3.0),
            "first_byte_timeout": first_byte_timeout.max(2.4),
        });
    }
    if kind == "tor" {
        return json!({
            "kind": "socks5",
            "host": "127.0.0.1",
            "port": port,
            "label": "warp-socks",
            "egress": "tor",
            "timeout": timeout.max(10.0),
            "first_byte_timeout": first_byte_timeout.max(8.0),
        });
    }
    json!({
        "kind": "socks5",
        "host": "127.0.0.1",
        "port": port,
        "label": "warp-socks",
        "timeout": timeout,
        "first_byte_timeout": first_byte_timeout,
    })
}

pub fn normalize_secondary_profile_block(block: &Value) -> Value {
    let Some(obj) = block.as_object() else {
        return json!({"group": "", "profile": ""});
    };
    let mut profile = obj.get("profile").and_then(Value::as_str).unwrap_or("").trim().to_owned();
    let mut group = obj.get("group").and_then(Value::as_str).unwrap_or("").trim().to_owned();
    if !profile.is_empty() && group.is_empty() {
        if let Some((prefix, _)) = profile.split_once('/') {
            group = prefix.trim().to_owned();
        }
    }
    if !profile.is_empty() {
        let valid_prefix = profile.split_once('/').is_some_and(|(prefix, _)| {
            let p_low = prefix.trim().to_ascii_lowercase();
            let g_low = group.to_ascii_lowercase();
            p_low == g_low
                || (group == GROUP_CUSTOM && prefix == GROUP_VLESS)
                || (group == RING_NOVA
                    && (p_low == GROUP_CUSTOM.to_ascii_lowercase()
                        || p_low == GROUP_VLESS.to_ascii_lowercase()))
        });
        if !valid_prefix {
            profile.clear();
        }
    }
    let mut out = json!({"group": group, "profile": profile});
    if primary_kind_of_group(&group) == PRIMARY_PROTON {
        let country = normalize_country(obj.get("country").and_then(Value::as_str).unwrap_or(""));
        if !country.is_empty() && profile.is_empty() {
            out["country"] = json!(country);
        }
        if let Some(port) = obj.get("port").and_then(normalize_proton_port) {
            out["port"] = json!(port);
        }
    }
    out
}

pub fn secondary_choice(settings: &Value) -> Value {
    let obj = settings.as_object();
    let mode_raw = obj
        .and_then(|s| s.get("secondary"))
        .and_then(|b| b.as_object().and_then(|m| m.get("mode")).or(Some(b)))
        .and_then(Value::as_str)
        .unwrap_or("");
    let opera_raw = obj.and_then(|s| s.get("opera_region")).and_then(Value::as_str).unwrap_or("");
    let tor_raw = obj
        .and_then(|s| s.get("tor"))
        .and_then(Value::as_object)
        .and_then(|t| t.get("entry"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let prof = normalize_secondary_profile_block(
        obj.and_then(|s| s.get("secondary_profile")).unwrap_or(&Value::Null),
    );
    let mut out = json!({
        "mode": normalize_secondary_mode(mode_raw),
        "opera_region": normalize_opera_region(opera_raw, "EU"),
        "tor_entry": normalize_tor_entry(tor_raw),
        "profile_group": prof["group"],
        "profile": prof["profile"],
    });
    if let Some(c) = prof.get("country") {
        out["country"] = c.clone();
    }
    if let Some(p) = prof.get("port") {
        out["port"] = p.clone();
    }
    out
}

pub fn secondary_pill_key(choice: &Value) -> String {
    let obj = choice.as_object();
    let mode = normalize_secondary_mode(obj.and_then(|c| c.get("mode")).and_then(Value::as_str).unwrap_or(""));
    if mode == SECONDARY_OPERA {
        let region = normalize_opera_region(
            obj.and_then(|c| c.get("opera_region")).and_then(Value::as_str).unwrap_or(""),
            "EU",
        );
        return format!("opera:{region}");
    }
    if mode == SECONDARY_PROFILE {
        let group = obj.and_then(|c| c.get("profile_group")).and_then(Value::as_str).unwrap_or("").trim();
        let profile = obj.and_then(|c| c.get("profile")).and_then(Value::as_str).unwrap_or("").trim();
        if profile.is_empty() {
            if group == RING_NOVA {
                return "nova".to_owned();
            }
            if group == GROUP_PROTON {
                return "proton".to_owned();
            }
            if group == GROUP_CLOUDFLARE {
                return "cf_awg".to_owned();
            }
        }
    }
    mode.to_owned()
}

pub fn secondary_choice_for_pill(pill_key: &str, current: &Value) -> Value {
    let cur_region = normalize_opera_region(
        current.get("opera_region").and_then(Value::as_str).unwrap_or(""),
        "EU",
    );
    let key = pill_key.trim();
    let low = key.to_ascii_lowercase();
    if let Some((_, reg)) = key.split_once(':') {
        if low.starts_with("opera:") {
            return json!({"mode": SECONDARY_OPERA, "opera_region": normalize_opera_region(reg, &cur_region), "profile_group": ""});
        }
    }
    match low.as_str() {
        "nova" => json!({"mode": SECONDARY_PROFILE, "opera_region": cur_region, "profile_group": RING_NOVA}),
        "proton" => json!({"mode": SECONDARY_PROFILE, "opera_region": cur_region, "profile_group": GROUP_PROTON}),
        "cf_awg" => json!({"mode": SECONDARY_PROFILE, "opera_region": cur_region, "profile_group": GROUP_CLOUDFLARE}),
        _ => json!({"mode": normalize_secondary_mode(&low), "opera_region": cur_region, "profile_group": ""}),
    }
}

pub fn is_foreign_primary_kind(kind: &str) -> bool {
    matches!(
        kind.trim().to_ascii_lowercase().as_str(),
        PRIMARY_PROTON | PRIMARY_NOVA | PRIMARY_OPERA | PRIMARY_TOR
    )
}

pub fn secondary_needed(
    secondary_mode: &str,
    primary_up: bool,
    primary_foreign: bool,
    primary_kind: &str,
    primary_country: &str,
    routes: &Map<String, Value>,
) -> bool {
    let mode = normalize_secondary_mode(secondary_mode);
    if mode == SECONDARY_OFF {
        return false;
    }
    if mode != SECONDARY_AUTO {
        return true;
    }
    if routes.values().any(|v| {
        v.as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("opera"))
    }) {
        return true;
    }
    if !primary_up {
        return true;
    }
    let cc = normalize_country(primary_country);
    if !cc.is_empty() {
        return !is_foreign_country(&cc);
    }
    !(primary_foreign || is_foreign_primary_kind(primary_kind))
}

pub fn secondary_auto_should_defer_startup(
    secondary_mode: &str,
    primary_choice_kind: &str,
    routes: &Map<String, Value>,
) -> bool {
    if normalize_secondary_mode(secondary_mode) != SECONDARY_AUTO {
        return false;
    }
    if routes.values().any(|v| {
        v.as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("opera"))
    }) {
        return false;
    }
    matches!(
        primary_choice_kind.trim().to_ascii_lowercase().as_str(),
        PRIMARY_AUTO | PRIMARY_PROTON | PRIMARY_NOVA | PRIMARY_OPERA | PRIMARY_TOR
    )
}

pub fn secondary_attempts(choice: &Value, last: &Value, primary_kind: &str) -> Vec<(String, String)> {
    let obj = choice.as_object();
    let mode = normalize_secondary_mode(obj.and_then(|c| c.get("mode")).and_then(Value::as_str).unwrap_or(""));
    if mode == SECONDARY_OFF {
        return Vec::new();
    }
    let region = normalize_opera_region(
        obj.and_then(|c| c.get("opera_region")).and_then(Value::as_str).unwrap_or(""),
        "EU",
    );
    let entry = normalize_tor_entry(
        obj.and_then(|c| c.get("tor_entry")).and_then(Value::as_str).unwrap_or(""),
    );
    if mode == SECONDARY_PROFILE {
        let target = obj
            .and_then(|c| c.get("profile"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| obj.and_then(|c| c.get("profile_group")).and_then(Value::as_str))
            .unwrap_or("");
        return vec![(SECONDARY_PROFILE.to_owned(), target.to_owned())];
    }
    if mode == SECONDARY_OPERA {
        return vec![(SECONDARY_OPERA.to_owned(), region)];
    }
    if mode == SECONDARY_TOR {
        return vec![(SECONDARY_TOR.to_owned(), entry)];
    }
    let pk = primary_kind.trim().to_ascii_lowercase();
    let mut ring: Vec<(String, String)> = Vec::new();
    if pk == PRIMARY_PROTON {
        ring.push((SECONDARY_PROFILE.to_owned(), RING_NOVA.to_owned()));
        ring.push((SECONDARY_PROFILE.to_owned(), GROUP_PROTON.to_owned()));
    } else {
        ring.push((SECONDARY_PROFILE.to_owned(), GROUP_PROTON.to_owned()));
        ring.push((SECONDARY_PROFILE.to_owned(), RING_NOVA.to_owned()));
    }
    if pk != PRIMARY_OPERA {
        for r in OPERA_REGIONS {
            ring.push((SECONDARY_OPERA.to_owned(), (*r).to_owned()));
        }
    }
    if pk != PRIMARY_TOR {
        ring.push((SECONDARY_TOR.to_owned(), "auto".to_owned()));
    }
    let last_obj = last.as_object();
    let last_kind = last_obj
        .and_then(|l| l.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let remembered = if last_kind == SECONDARY_OPERA && pk != PRIMARY_OPERA {
        Some((
            SECONDARY_OPERA.to_owned(),
            normalize_opera_region(
                last_obj.and_then(|l| l.get("region")).and_then(Value::as_str).unwrap_or(""),
                "EU",
            ),
        ))
    } else if last_kind == SECONDARY_TOR && pk != PRIMARY_TOR {
        Some((
            SECONDARY_TOR.to_owned(),
            normalize_tor_entry(
                last_obj.and_then(|l| l.get("entry")).and_then(Value::as_str).unwrap_or(""),
            ),
        ))
    } else if last_kind == SECONDARY_PROFILE {
        last_obj
            .and_then(|l| l.get("profile"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| (SECONDARY_PROFILE.to_owned(), p.to_owned()))
    } else {
        None
    };
    if let Some(rem) = remembered {
        let mut out = Vec::with_capacity(ring.len() + 1);
        out.push(rem.clone());
        for item in ring {
            if item != rem {
                out.push(item);
            }
        }
        return out;
    }
    ring
}

pub fn secondary_indicator_label(kind: &str, region: &str, standby: bool) -> String {
    let k = normalize_secondary_kind(kind);
    if k == SECONDARY_OFF {
        return "ВЫКЛ".to_owned();
    }
    if standby {
        return "ОЖИД.".to_owned();
    }
    if k == SECONDARY_TOR {
        return "TOR".to_owned();
    }
    if k == SECONDARY_PROFILE {
        let name = region.trim().to_ascii_uppercase();
        return if name.is_empty() { "СВОЙ".to_owned() } else { name };
    }
    let mut label = region.trim().to_ascii_uppercase();
    if let Some(rest) = label.strip_prefix("AM") {
        label = format!("US{rest}");
    }
    if label.is_empty() { "EU".to_owned() } else { label }
}

pub fn secondary_ports(kind: &str) -> (u16, u16) {
    match normalize_secondary_kind(kind) {
        SECONDARY_OFF => (0, 0),
        SECONDARY_TOR => (TOR_HTTP_PORT, TOR_SOCKS_PORT),
        SECONDARY_PROFILE => (SECONDARY_PROFILE_HTTP_PORT, SECONDARY_PROFILE_SOCKS_PORT),
        _ => (OPERA_HTTP_PORT, 0),
    }
}

pub fn secondary_pac_tokens(kind: &str, http_port: Option<u16>, socks_port: Option<u16>) -> Vec<String> {
    match normalize_secondary_kind(kind) {
        SECONDARY_OFF => Vec::new(),
        SECONDARY_TOR => vec![
            format!("SOCKS5 127.0.0.1:{}", socks_port.unwrap_or(TOR_SOCKS_PORT)),
            format!("PROXY 127.0.0.1:{}", http_port.unwrap_or(TOR_HTTP_PORT)),
        ],
        SECONDARY_PROFILE => vec![
            format!("SOCKS5 127.0.0.1:{}", socks_port.unwrap_or(SECONDARY_PROFILE_SOCKS_PORT)),
            format!("PROXY 127.0.0.1:{}", http_port.unwrap_or(SECONDARY_PROFILE_HTTP_PORT)),
        ],
        _ => vec![format!("PROXY 127.0.0.1:{}", http_port.unwrap_or(OPERA_HTTP_PORT))],
    }
}

pub fn secondary_http_attempt(state: &Value, timeout: f64, first_byte_timeout: f64) -> Value {
    let sec = state.get("secondary").and_then(Value::as_object);
    let kind = normalize_secondary_kind(sec.and_then(|s| s.get("kind")).and_then(Value::as_str).unwrap_or(""));
    let (http_port, _) = secondary_ports(kind);
    let mut t = timeout;
    let mut fbt = first_byte_timeout;
    if kind == SECONDARY_TOR {
        t = t.max(10.0);
        fbt = fbt.max(8.0);
    } else if kind == SECONDARY_PROFILE {
        t = t.max(6.0);
        fbt = fbt.max(5.0);
    }
    json!({
        "kind": "http",
        "host": "127.0.0.1",
        "port": http_port,
        "label": "opera-http",
        "egress": kind,
        "timeout": t,
        "first_byte_timeout": fbt,
    })
}

#[derive(Debug, Deserialize)]
pub struct MakeEgressReq {
    pub primary_up: bool,
    #[serde(default)]
    pub primary_kind: String,
    #[serde(default)]
    pub primary_label: String,
    #[serde(default)]
    pub primary_country: String,
    pub secondary_up: bool,
    #[serde(default = "default_opera_kind")]
    pub secondary_kind: String,
    #[serde(default)]
    pub secondary_label: String,
    #[serde(default)]
    pub secondary_country: String,
    #[serde(default = "default_true")]
    pub secondary_needed: bool,
    #[serde(default)]
    pub dns_ai: bool,
    pub now: f64,
}

fn default_opera_kind() -> String {
    SECONDARY_OPERA.to_owned()
}

fn default_true() -> bool {
    true
}

pub fn make_egress_state(req: &MakeEgressReq) -> Value {
    let country = normalize_country(&req.primary_country);
    let skind = normalize_secondary_kind(&req.secondary_kind);
    let scode = normalize_country(&req.secondary_country);
    let (p_socks, p_http) = primary_ports(&req.primary_kind);
    let (s_http, s_socks) = secondary_ports(skind);
    let updated = (req.now * 1000.0).round() / 1000.0;
    json!({
        "version": 1,
        "updated_at": updated,
        "dns_ai": req.dns_ai,
        "primary": {
            "up": req.primary_up,
            "kind": req.primary_kind,
            "label": req.primary_label,
            "country": country,
            "foreign": is_foreign_country(&country),
            "socks_port": p_socks,
            "http_port": p_http,
        },
        "secondary": {
            "up": req.secondary_up && skind != SECONDARY_OFF,
            "needed": req.secondary_needed && skind != SECONDARY_OFF,
            "kind": skind,
            "label": req.secondary_label,
            "country": scode,
            "http_port": s_http,
            "socks_port": s_socks,
        },
    })
}

pub fn normalize_egress_state(payload: &Value, now: f64) -> Value {
    let mut state = json!({
        "version": 1,
        "updated_at": 0.0,
        "fresh": false,
        "dns_ai": false,
        "primary": {
            "up": false, "kind": "", "label": "", "country": "", "foreign": false,
            "socks_port": PRIMARY_SOCKS_PORT, "http_port": 0,
        },
        "secondary": {
            "up": false, "needed": true, "kind": SECONDARY_OPERA, "label": "", "country": "",
            "http_port": OPERA_HTTP_PORT, "socks_port": 0,
        },
    });
    let Some(obj) = payload.as_object() else {
        return state;
    };
    let updated = obj.get("updated_at").and_then(Value::as_f64).unwrap_or(0.0);
    let updated = if updated.is_finite() { updated } else { 0.0 };
    state["updated_at"] = json!(updated);
    let diff = now - updated;
    let fresh = updated > 0.0 && (-2.0..=EGRESS_FOREIGN_TRUST_SEC).contains(&diff);

    if let Some(p) = obj.get("primary").and_then(Value::as_object) {
        let pkind = p.get("kind").and_then(Value::as_str).unwrap_or("");
        let (p_socks, p_http) = primary_ports(pkind);
        let country = normalize_country(p.get("country").and_then(Value::as_str).unwrap_or(""));
        let p_foreign = p.get("foreign").and_then(Value::as_bool) != Some(false);
        state["primary"] = json!({
            "up": p.get("up").and_then(Value::as_bool).unwrap_or(false),
            "kind": pkind,
            "label": p.get("label").and_then(Value::as_str).unwrap_or(""),
            "country": country,
            "foreign": fresh && is_foreign_country(&country) && p_foreign,
            "socks_port": p_socks,
            "http_port": p_http,
        });
    }
    if let Some(s) = obj.get("secondary").and_then(Value::as_object) {
        let skind = normalize_secondary_kind(s.get("kind").and_then(Value::as_str).unwrap_or(""));
        let (s_http, s_socks) = secondary_ports(skind);
        let needed = s.get("needed").and_then(Value::as_bool).unwrap_or(skind != SECONDARY_OFF);
        state["secondary"] = json!({
            "up": skind != SECONDARY_OFF && s.get("up").and_then(Value::as_bool).unwrap_or(false),
            "needed": skind != SECONDARY_OFF && needed,
            "kind": skind,
            "label": s.get("label").and_then(Value::as_str).unwrap_or(""),
            "country": normalize_country(s.get("country").and_then(Value::as_str).unwrap_or("")),
            "http_port": s_http,
            "socks_port": s_socks,
        });
    }
    state["fresh"] = json!(fresh);
    state["dns_ai"] = json!(fresh && obj.get("dns_ai").and_then(Value::as_bool).unwrap_or(false));
    state
}

pub fn ai_apps_auto_slots(
    primary_up: bool,
    primary_country: &str,
    secondary_up: bool,
    secondary_country: &str,
    secondary_kind: &str,
) -> Vec<&'static str> {
    let mut slots = Vec::new();
    if primary_up && is_ai_safe_country(primary_country) {
        slots.push("primary");
    }
    let skind = normalize_secondary_kind(secondary_kind);
    let known_abroad = matches!(skind, SECONDARY_OPERA | SECONDARY_TOR);
    let measured = normalize_country(secondary_country);
    let sec_safe = if measured.is_empty() { known_abroad } else { is_ai_safe_country(&measured) };
    if secondary_up && skind != SECONDARY_OFF && sec_safe {
        slots.push("secondary");
    }
    slots
}

pub fn ai_apps_auto_slots_from_state(state: &Value) -> Vec<&'static str> {
    let fresh = state.get("fresh").and_then(Value::as_bool).unwrap_or(false);
    let p = state.get("primary").and_then(Value::as_object);
    let s = state.get("secondary").and_then(Value::as_object);
    ai_apps_auto_slots(
        fresh && p.and_then(|o| o.get("up")).and_then(Value::as_bool).unwrap_or(false),
        p.and_then(|o| o.get("country")).and_then(Value::as_str).unwrap_or(""),
        fresh && s.and_then(|o| o.get("up")).and_then(Value::as_bool).unwrap_or(false),
        s.and_then(|o| o.get("country")).and_then(Value::as_str).unwrap_or(""),
        s.and_then(|o| o.get("kind")).and_then(Value::as_str).unwrap_or(""),
    )
}

pub fn browser_auto_slots(
    primary_up: bool,
    secondary_up: bool,
    primary_foreign: bool,
    secondary_foreign: bool,
) -> (Vec<&'static str>, Vec<&'static str>) {
    if primary_up && secondary_up {
        let mut main = vec!["primary"];
        if secondary_foreign {
            main.push("secondary");
        }
        let mut second = vec!["secondary"];
        if primary_foreign {
            second.push("primary");
        }
        return (main, second);
    }
    if primary_up && primary_foreign {
        return (vec!["primary"], vec!["primary"]);
    }
    if secondary_up && secondary_foreign {
        return (vec!["secondary"], vec!["secondary"]);
    }
    (Vec::new(), Vec::new())
}

pub fn route_chain(
    slots: &[String],
    primary_up: bool,
    secondary_up: bool,
    primary_tokens: &str,
    secondary_tokens: &str,
    last_resort: &str,
) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for slot in slots {
        if slot == "primary" && primary_up && !primary_tokens.trim().is_empty() {
            parts.push(primary_tokens);
        } else if slot == "secondary" && secondary_up && !secondary_tokens.trim().is_empty() {
            parts.push(secondary_tokens);
        }
    }
    if parts.is_empty() {
        last_resort.to_owned()
    } else {
        parts.join("; ")
    }
}

pub fn filter_profile_rows(rows: &[(String, String)], query: &str) -> Vec<(String, String)> {
    let words: Vec<String> = query
        .to_ascii_lowercase()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if words.is_empty() {
        return rows.to_vec();
    }
    rows.iter()
        .filter(|(pid, name)| {
            let hay = format!("{name} {pid}").to_lowercase();
            words.iter().all(|w| hay.contains(w))
        })
        .cloned()
        .collect()
}

pub fn selector_spec() -> Value {
    let p_chips: Vec<Value> = PRIMARY_CHIPS
        .iter()
        .map(|(k, l)| json!({"key": k, "label": l}))
        .collect();
    let s_chips: Vec<Value> = SECONDARY_CHIPS
        .iter()
        .map(|(k, l)| json!({"key": k, "label": l}))
        .collect();
    let tor_entries: Vec<Value> = [
        ("auto", "Авто"),
        ("webtunnel", "WebTunnel"),
        ("obfs4", "obfs4"),
        ("snowflake", "Snowflake"),
        ("vanilla", "Vanilla"),
        ("direct", "Без мостов"),
    ]
    .iter()
    .map(|(k, l)| json!({"key": k, "label": l}))
    .collect();
    json!({
        "primary_chips": p_chips,
        "secondary_chips": s_chips,
        "opera_regions": OPERA_REGIONS,
        "tor_entries": tor_entries,
        "preferred_countries": PREFERRED_COUNTRIES,
    })
}

pub fn dedupe_strings(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    items.into_iter().filter(|s| seen.insert(s.clone())).collect()
}

#[derive(Debug, Serialize)]
pub struct SlotPorts {
    pub socks_port: u16,
    pub http_port: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primary_choice_roundtrip_covers_proton_nova_opera_tor() {
        let sel = selection_for_primary("proton", "nl", "", Some(&json!(443)), "", "");
        assert_eq!(sel, json!({"version": 1, "mode": "group", "group": "AWG Proton", "country": "NL", "port": 443}));
        let back = primary_choice_from_selection(&sel);
        assert_eq!(back["kind"], "proton");
        assert_eq!(back["country"], "NL");
        assert_eq!(back["port"], 443);

        let opera = selection_for_primary("opera", "", "", None, "us", "");
        assert_eq!(opera, json!({"version": 1, "mode": "opera", "region": "US"}));
        assert_eq!(primary_choice_from_selection(&opera)["opera_region"], "US");

        let tor = selection_for_primary("tor", "", "", None, "", "obfs4");
        assert_eq!(tor, json!({"version": 1, "mode": "tor", "entry": "obfs4"}));
        assert_eq!(primary_choice_from_selection(&tor)["tor_entry"], "obfs4");

        let nova = selection_for_primary("nova", "", "", None, "", "");
        assert_eq!(primary_choice_from_selection(&nova)["kind"], "nova");
    }

    #[test]
    fn secondary_demand_skips_when_primary_foreign_and_wakes_on_ru_or_route() {
        let auto_routes = Map::new();
        assert!(!secondary_needed("auto", true, true, "proton", "NL", &auto_routes));
        assert!(!secondary_needed("auto", true, false, "proton", "", &auto_routes));
        assert!(secondary_needed("auto", true, false, "cf_awg", "RU", &auto_routes));
        assert!(secondary_needed("auto", false, false, "proton", "", &auto_routes));
        assert!(!secondary_needed("off", true, false, "cf_awg", "RU", &auto_routes));

        let mut opera_routes = Map::new();
        opera_routes.insert("browser".to_owned(), json!("opera"));
        assert!(secondary_needed("auto", true, true, "proton", "NL", &opera_routes));
        assert!(!secondary_needed("off", true, true, "proton", "NL", &opera_routes));
    }

    #[test]
    fn secondary_ring_avoids_primary_singleton_and_prefers_distinct_provider() {
        let ring = secondary_attempts(&json!({"mode": "auto"}), &Value::Null, "proton");
        assert_eq!(ring[0], ("profile".to_owned(), "Nova".to_owned()));
        assert_eq!(ring[1], ("profile".to_owned(), "AWG Proton".to_owned()));

        let no_opera = secondary_attempts(&json!({"mode": "auto"}), &Value::Null, "opera");
        assert!(no_opera.iter().all(|(k, _)| k != "opera"));

        let no_tor = secondary_attempts(&json!({"mode": "auto"}), &Value::Null, "tor");
        assert!(no_tor.iter().all(|(k, _)| k != "tor"));

        assert!(secondary_attempts(&json!({"mode": "off"}), &Value::Null, "cf_awg").is_empty());
    }

    #[test]
    fn proton_country_and_nova_secondary_profile_normalize() {
        assert_eq!(proton_country_of("NL-966"), "NL");
        assert_eq!(proton_country_of("AWG Proton/NL-966"), "NL");
        assert_eq!(proton_country_of("NL-FREE-128"), "NL");
        assert_eq!(proton_country_of("WARPv1_1"), "");
        assert_eq!(proton_country_of("mine"), "");
        assert_eq!(proton_country_of("XX-99"), "");

        let nova_block = normalize_secondary_profile_block(&json!({
            "group": "Nova",
            "profile": "Custom/node1",
        }));
        assert_eq!(nova_block, json!({"group": "Nova", "profile": "Custom/node1"}));

        let nova_vless = normalize_secondary_profile_block(&json!({
            "group": "Nova",
            "profile": "VLESS/node2",
        }));
        assert_eq!(nova_vless, json!({"group": "Nova", "profile": "VLESS/node2"}));
    }
}
